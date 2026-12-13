//! Hard Spec Suite 4:
//! 1. Exact-Once `AF_DATA_CONFIRM` Conservation Law Chaos Driver (`SWRA198` §3.2,
//!    `05-3474-23` §2.2.8.4, Spinel §2.1.3) + `AF_OPT_EN_SECURITY (0x40)` fail-closed,
//!    `AF_OPT_SKIP_ROUTING (0x80)` exact MTU boundary, and `trans_id` wraparound/reuse.
//! 2. Deterministic Virtual 16-Slot MultiPAN RCP Simulator (`openthread-spinel.h`,
//!    Spinel §2–5 & HDLC-Lite): strict 16-slot arbiter queue, configurable TX latency &
//!    `LAST_STATUS`, mid-burst unsolicited resets (`112..=120`), full HDLC-Lite framing,
//!    30-device ZNP burst + SED indirect polls + concurrent APS ACKs, and ordered recovery.
//! 3. Inter-PAN / Touchlink Off-Channel Hold Race Matrix (`13-0402-13` §8.7–8.8,
//!    `SWRA198` §3.2.1.6): `{Set ch 11/20/25} x {Mgmt_NWK_Update 9 s switch expiry,
//!    MG24 Reset 112..=120, Host Disconnect, InterPan Clr} x {queued intra-PAN
//!    unicasts/broadcasts, 15/15 TIDs}`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, decode_stream_raw_tx, encode_hdlc, encode_spinel_frame,
    encode_stream_raw_rx, encode_uint21, HdlcDecoder, Iid, SpinelCmd, SpinelFrame, SpinelHeader,
    SpinelProp, StreamRawRxMeta, HDLC_ESCAPE, HDLC_FLAG, HDLC_VENDOR, HDLC_XOFF, HDLC_XON,
};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, ApsDeliveryMode, ApsFrameType, ApsHeader,
    NwkAuxSecHeader, NwkDiscoverRoute, NwkFrameControl, NwkFrameType, NwkHeader, CLUSTER_ON_OFF,
    CLUSTER_TOUCHLINK, NWK_CMD_LEAVE, NWK_INTERPAN_FCF, PROFILE_HA, PROFILE_ZLL,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, zdo_cmd, AfDataConfirm, AfDataRequest, AfDataRequestExt, AfDataRequestSrcRtg,
    AfInterPanCtlReq, AfRegisterReq, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq,
    InMemoryNvStore, InterPanCtlCmd, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, NvStore,
    SysOsalNvWriteReq, SysSetTxPowerReq, ZnpStatus, NV_PANID, NV_PRECFGKEY,
};

// ===========================================================================
// Protocol constants
// ===========================================================================

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_PAN_ID: u16 = 0x1A62;
const HOME_CHANNEL: u8 = 15;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const TEST_TCLK_SEED: [u8; 32] = [0x5A; 32];

const AF_OPT_ACK_REQUEST: u8 = 0x10;
const AF_OPT_EN_SECURITY: u8 = 0x40;
const AF_OPT_SKIP_ROUTING: u8 = 0x80;

// OpenThread `SPINEL_STATUS_*` (`specs/openthread-spinel.h`).
const SPINEL_STATUS_OK: u32 = 0;
const SPINEL_STATUS_NOMEM: u32 = 2;
const SPINEL_STATUS_DROPPED: u32 = 14;
const SPINEL_STATUS_NO_ACK: u32 = 17;
const SPINEL_STATUS_CCA_FAILURE: u32 = 18;
const SPINEL_STATUS_RESET_MIN: u32 = 112;
const SPINEL_STATUS_RESET_MAX: u32 = 120;

const MAC_CMD_DATA_REQUEST: u8 = 0x04;

// ===========================================================================
// Deterministic SplitMix64 PRNG
// ===========================================================================

struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }
}

// ===========================================================================
// ZNP / Spinel / IEEE 802.15.4 wire helpers
// ===========================================================================

fn decode_znp_frames(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn encode_spinel_last_status_uint21(tid: u8, status: u32) -> Vec<u8> {
    let mut payload = [0u8; 3];
    let plen = encode_uint21(status, &mut payload).expect("encode uint21 status");
    let frame = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, tid),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::LastStatus),
        payload: &payload[..plen],
    };
    let mut out = vec![0u8; 16];
    let n = encode_spinel_frame(&frame, &mut out).expect("encode last_status");
    out.truncate(n);
    out
}

/// OpenThread 3-byte TX-done `PROP_LAST_STATUS` (`[status, frame_pending, header_updated]`).
fn encode_spinel_last_status_3byte(tid: u8, status: u8, fp: u8, hu: u8) -> Vec<u8> {
    let payload = [status, fp, hu];
    let frame = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, tid),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::LastStatus),
        payload: &payload,
    };
    let mut out = vec![0u8; 16];
    let n = encode_spinel_frame(&frame, &mut out).expect("encode 3-byte last_status");
    out.truncate(n);
    out
}

fn wrap_stream_raw_rx(psdu: &[u8], meta: Option<StreamRawRxMeta>) -> Vec<u8> {
    let payload = if let Some(m) = meta {
        let mut buf = vec![0u8; psdu.len() + 64];
        let n = encode_stream_raw_rx(psdu, &m, &mut buf).expect("encode stream_raw_rx");
        buf.truncate(n);
        buf
    } else {
        psdu.to_vec()
    };
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &payload,
    };
    let mut out = vec![0u8; payload.len() + 16];
    let n = encode_spinel_frame(&sp, &mut out).expect("encode spinel rx");
    out.truncate(n);
    out
}

fn build_mac_data_psdu(pan_id: u16, src_short: u16, mac_seq: u8, nwk_buf: &[u8]) -> Vec<u8> {
    let mac = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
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
        seq_num: Some(mac_seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload: nwk_buf,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&mac, &mut psdu).expect("build mac data");
    psdu[..n].to_vec()
}

#[allow(clippy::too_many_arguments)]
fn build_encrypted_zcl_psdu(
    pan_id: u16,
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    nwk_seq: u8,
    aps_counter: u8,
    ack_request: bool,
    zcl_payload: &[u8],
) -> Vec<u8> {
    let aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request,
        extended_header: false,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(1),
        aps_counter,
        ext_hdr: None,
    };
    let mut aps_bytes = aps.encode();
    aps_bytes.extend_from_slice(zcl_payload);

    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: src_short,
        radius: 5,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let nwk_buf =
        encrypt_nwk_frame(&nwk_hdr, &aux, &aps_bytes, &TEST_NWK_KEY).expect("encrypt nwk");
    build_mac_data_psdu(pan_id, src_short, nwk_seq, &nwk_buf)
}

#[allow(clippy::too_many_arguments)]
fn build_encrypted_aps_ack_psdu(
    pan_id: u16,
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    nwk_seq: u8,
    dst_ep: u8,
    src_ep: u8,
    cluster_id: u16,
    profile_id: u16,
    aps_counter: u8,
) -> Vec<u8> {
    let aps = ApsHeader {
        frame_type: ApsFrameType::Ack,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(dst_ep),
        group_id: None,
        cluster_id: Some(cluster_id),
        profile_id: Some(profile_id),
        src_endpoint: Some(src_ep),
        aps_counter,
        ext_hdr: None,
    }
    .encode();

    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: src_short,
        radius: 5,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let nwk_buf = encrypt_nwk_frame(&nwk_hdr, &aux, &aps, &TEST_NWK_KEY).expect("encrypt aps ack");
    build_mac_data_psdu(pan_id, src_short, nwk_seq, &nwk_buf)
}

fn build_encrypted_nwk_leave_psdu(
    pan_id: u16,
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    nwk_seq: u8,
    rejoin: bool,
) -> Vec<u8> {
    let leave_opts: u8 = if rejoin { 0x20 } else { 0x00 };
    let cmd_payload = [NWK_CMD_LEAVE, leave_opts];
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: NwkFrameType::Command,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: true,
            source_route: false,
            dst_ieee: false,
            src_ieee: true,
            end_device_initiator: false,
        },
        dst_addr: 0x0000,
        src_addr: src_short,
        radius: 5,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let nwk_buf =
        encrypt_nwk_frame(&nwk_hdr, &aux, &cmd_payload, &TEST_NWK_KEY).expect("encrypt leave");
    build_mac_data_psdu(pan_id, src_short, nwk_seq, &nwk_buf)
}

fn build_mac_data_request_psdu(pan_id: u16, src_short: u16, mac_seq: u8) -> Vec<u8> {
    let mac = FrameBuilder {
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
        seq_num: Some(mac_seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload: &[MAC_CMD_DATA_REQUEST],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&mac, &mut psdu).expect("build mac data request");
    psdu[..n].to_vec()
}

fn build_mgmt_nwk_update_channel_switch(target_channel: u8) -> MtFrame {
    let mask = 1u32 << target_channel;
    let mut payload = Vec::with_capacity(11);
    payload.extend_from_slice(&0xFFFDu16.to_le_bytes()); // DstAddr (broadcast)
    payload.push(0x0F); // DstAddrMode (broadcast)
    payload.extend_from_slice(&mask.to_le_bytes()); // ChannelMask
    payload.push(0xFE); // ScanDuration = 0xFE (channel change)
    payload.push(0x00); // ScanCount (unused for 0xFE)
    payload.extend_from_slice(&0x0000u16.to_le_bytes()); // NwkManagerAddr
    MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, payload)
}

fn build_ready_ncp(ot_meta: bool, channel: u8) -> ZigbeeNcp<InMemoryNvStore> {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp.set_ot_stream_raw_meta(ot_meta);
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: TEST_PAN_ID.to_le_bytes().to_vec(),
        }
        .to_frame()
        .encode(),
        1_000,
    );
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame()
        .encode(),
        1_010,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << channel,
        }
        .to_frame()
        .encode(),
        1_020,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        1_030,
    );
    for (idx, &(ep, prof)) in [
        (1u8, PROFILE_HA),
        (2u8, PROFILE_HA),
        (3u8, PROFILE_HA),
        (12u8, PROFILE_ZLL),
    ]
    .iter()
    .enumerate()
    {
        ncp.feed_znp_bytes(
            &AfRegisterReq {
                endpoint: ep,
                app_prof_id: prof,
                app_device_id: 0x0005,
                app_dev_ver: 0,
                latency_req: 0,
                in_clusters: vec![CLUSTER_ON_OFF, CLUSTER_TOUCHLINK],
                out_clusters: vec![CLUSTER_ON_OFF, CLUSTER_TOUCHLINK],
            }
            .to_frame()
            .encode(),
            1_040 + (idx as u64) * 10,
        );
    }
    ncp.feed_znp_bytes(
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Reg.as_u8(),
            data: [12, 0, 0, 0],
            data_len: 1,
        }
        .to_frame()
        .encode(),
        1_100,
    );
    ncp.tick(5_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
    ncp
}

fn add_direct_router<N: NvStore>(ncp: &mut ZigbeeNcp<N>, short: u16, ieee: u64, now_us: u64) {
    ncp.host_mut()
        .expect("host formed")
        .import_backup_device(short, ieee, None);
    let psdu = build_encrypted_zcl_psdu(
        ncp.host().expect("host").config().pan_id,
        short,
        ieee,
        1,
        1,
        1,
        false,
        &[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x00],
    );
    let sp = wrap_stream_raw_rx(&psdu, None);
    let _ = ncp.feed_spinel_frame(&sp, now_us);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

fn add_sleepy_end_device<N: NvStore>(ncp: &mut ZigbeeNcp<N>, short: u16, ieee: u64) {
    let host = ncp.host_mut().expect("host formed");
    host.import_backup_device(short, ieee, None);
    assert!(
        host.mark_backup_end_device(short, false),
        "mark_backup_end_device({short:#06X}) must succeed"
    );
}

// ===========================================================================
// Outbound Spinel StreamRaw frame inspector
// ===========================================================================

#[derive(Debug, Clone)]
struct DecodedApsTx {
    nwk_dst: u16,
    has_source_route: bool,
    mac_dst: u16,
    aps_frame_type: ApsFrameType,
    aps_ack_req: bool,
    aps_counter: u8,
    dst_ep: Option<u8>,
    src_ep: Option<u8>,
    cluster_id: Option<u16>,
    profile_id: Option<u16>,
}

#[derive(Debug, Clone)]
struct InspectedStreamRaw {
    tid: u8,
    channel: Option<u8>,
    psdu: Vec<u8>,
    is_interpan: bool,
    aps_tx: Option<DecodedApsTx>,
}

fn inspect_stream_raw_tx(raw_spinel: &[u8], ot_meta: bool) -> Option<InspectedStreamRaw> {
    let sp = decode_spinel_frame(raw_spinel).ok()?;
    if sp.cmd != SpinelCmd::PropValueSet || sp.prop != Some(SpinelProp::StreamRaw) {
        return None;
    }
    let (psdu, channel) = if ot_meta {
        let (p, meta) = decode_stream_raw_tx(sp.payload).expect("valid OT StreamRaw TX meta");
        (p.to_vec(), Some(meta.channel))
    } else {
        (sp.payload.to_vec(), None)
    };
    let parsed_mac = parse_frame(&psdu).ok()?;
    let mac_dst = match parsed_mac.prefix.dst_addr {
        Addr::Short(s) => s,
        _ => 0xFFFF,
    };
    let is_interpan = parsed_mac.payload.len() >= 2 && parsed_mac.payload[0..2] == NWK_INTERPAN_FCF;

    let aps_tx = if !is_interpan && parsed_mac.prefix.fcf.frame_type == FrameType::Data {
        decrypt_nwk_frame(parsed_mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE))
            .ok()
            .and_then(|dec| {
                if dec.header.frame_ctrl.frame_type != NwkFrameType::Data {
                    return None;
                }
                let (aps, _) = ApsHeader::parse(&dec.payload).ok()?;
                Some(DecodedApsTx {
                    nwk_dst: dec.header.dst_addr,
                    has_source_route: dec.header.source_route.is_some(),
                    mac_dst,
                    aps_frame_type: aps.frame_type,
                    aps_ack_req: aps.ack_request,
                    aps_counter: aps.aps_counter,
                    dst_ep: aps.dst_endpoint,
                    src_ep: aps.src_endpoint,
                    cluster_id: aps.cluster_id,
                    profile_id: aps.profile_id,
                })
            })
    } else {
        None
    };

    Some(InspectedStreamRaw {
        tid: sp.header.tid,
        channel,
        psdu,
        is_interpan,
        aps_tx,
    })
}

// ===========================================================================
// Reusable Simulator 1: Deterministic Virtual 16-Slot MultiPAN RCP
// ===========================================================================

#[derive(Debug, Clone)]
struct RcpQueuedTx {
    tid: u8,
    complete_at_us: u64,
    status: u32,
    use_3byte_status: bool,
    inspected: InspectedStreamRaw,
}

#[derive(Debug, Clone, Copy)]
enum RcpStatusMode {
    Fixed { status: u32, use_3byte: bool },
    HoldAll,
}

struct VirtualMultiPanRcp {
    /// Strict 16-slot arbiter queue (matches MG24 `zigbee_normal` 16-slot arbiter).
    tx_queue: VecDeque<RcpQueuedTx>,
    /// Active non-zero Spinel TIDs (`1..=15`) currently in-flight on the RCP.
    active_tids: BTreeSet<u8>,
    /// Peak observed arbiter queue depth (asserted `<= 16` on every push).
    max_queue_depth: usize,
    /// Per-frame simulated TX latency in microseconds.
    tx_latency_us: u64,
    /// Status policy for newly queued `StreamRaw` frames.
    status_mode: RcpStatusMode,
    /// Radio state tracked by the Virtual RCP.
    phy_chan: Option<u8>,
    phy_chan_history: Vec<u8>,
    pan_id: Option<u16>,
    saddr: Option<u16>,
    laddr: Option<u64>,
    max_children: Option<u8>,
    src_match_enabled: bool,
    src_match_short: BTreeSet<u16>,
    src_match_ext: BTreeSet<u64>,
    tx_power: Option<i8>,
    phy_enabled: bool,
    raw_stream_enabled: bool,
    /// Ordered log of all control properties applied since last reset.
    prop_log: Vec<(SpinelCmd, SpinelProp)>,
    /// All `StreamRaw` frames ever accepted by the RCP.
    tx_history: Vec<InspectedStreamRaw>,
    /// HDLC decoders for both wire directions (full HDLC-Lite verification).
    ncp_to_rcp_hdlc: HdlcDecoder<512>,
    rcp_to_ncp_hdlc: HdlcDecoder<512>,
    /// Total HDLC-Lite wire bytes transferred in both directions.
    hdlc_wire_bytes_tx: usize,
    hdlc_wire_bytes_rx: usize,
}

impl VirtualMultiPanRcp {
    fn new(tx_latency_us: u64) -> Self {
        Self {
            tx_queue: VecDeque::new(),
            active_tids: BTreeSet::new(),
            max_queue_depth: 0,
            tx_latency_us,
            status_mode: RcpStatusMode::Fixed {
                status: SPINEL_STATUS_OK,
                use_3byte: true,
            },
            phy_chan: Some(HOME_CHANNEL),
            phy_chan_history: Vec::new(),
            pan_id: Some(TEST_PAN_ID),
            saddr: Some(0x0000),
            laddr: Some(COORD_IEEE),
            max_children: Some(32),
            src_match_enabled: true,
            src_match_short: BTreeSet::new(),
            src_match_ext: BTreeSet::new(),
            tx_power: None,
            phy_enabled: true,
            raw_stream_enabled: true,
            prop_log: Vec::new(),
            tx_history: Vec::new(),
            ncp_to_rcp_hdlc: HdlcDecoder::new(),
            rcp_to_ncp_hdlc: HdlcDecoder::new(),
            hdlc_wire_bytes_tx: 0,
            hdlc_wire_bytes_rx: 0,
        }
    }

    fn set_status_mode(&mut self, mode: RcpStatusMode) {
        self.status_mode = mode;
    }

    /// Encode a raw Spinel frame over HDLC-Lite and feed it into the RCP's HDLC decoder.
    fn ingest_spinel_via_hdlc(&mut self, raw_spinel: &[u8], now_us: u64) {
        let mut hdlc_buf = vec![0u8; raw_spinel.len() * 2 + 16];
        let hdlc_len = encode_hdlc(raw_spinel, &mut hdlc_buf).expect("HDLC encode NCP->RCP");
        self.hdlc_wire_bytes_tx += hdlc_len;
        let mut decoded_frames = Vec::new();
        for &byte in &hdlc_buf[..hdlc_len] {
            if let Some(res) = self.ncp_to_rcp_hdlc.push_byte(byte) {
                decoded_frames.push(res.expect("HDLC-Lite NCP->RCP valid frame").to_vec());
            }
        }
        assert_eq!(
            decoded_frames.len(),
            1,
            "HDLC-Lite NCP->RCP must decode exactly 1 frame per encoded Spinel frame"
        );
        assert_eq!(
            decoded_frames[0].as_slice(),
            raw_spinel,
            "HDLC-Lite NCP->RCP roundtrip must be bit-exact"
        );
        self.handle_decoded_spinel(&decoded_frames[0], now_us);
    }

    fn handle_decoded_spinel(&mut self, raw_spinel: &[u8], now_us: u64) {
        let sp = decode_spinel_frame(raw_spinel).expect("valid Spinel frame from NCP");
        assert_eq!(sp.header.iid, Iid::Zigbee, "NCP must always emit IID 1");

        if sp.prop != Some(SpinelProp::StreamRaw) {
            assert_eq!(
                sp.header.tid, 0,
                "Spinel §2.1.3: control/property frame {:?} ({:?}) MUST use TID = 0, got {}",
                sp.cmd, sp.prop, sp.header.tid
            );
            if let Some(prop) = sp.prop {
                self.prop_log.push((sp.cmd, prop));
                match (sp.cmd, prop) {
                    (SpinelCmd::PropValueSet, SpinelProp::PhyChan) => {
                        let ch = sp.payload[0];
                        assert!((11..=26).contains(&ch), "invalid PhyChan {ch}");
                        self.phy_chan = Some(ch);
                        self.phy_chan_history.push(ch);
                    }
                    (SpinelCmd::PropValueSet, SpinelProp::Mac154PanId) => {
                        self.pan_id = Some(u16::from_le_bytes([sp.payload[0], sp.payload[1]]));
                    }
                    (SpinelCmd::PropValueSet, SpinelProp::Mac154Saddr) => {
                        self.saddr = Some(u16::from_le_bytes([sp.payload[0], sp.payload[1]]));
                    }
                    (SpinelCmd::PropValueSet, SpinelProp::Mac154Laddr) => {
                        let mut b = [0u8; 8];
                        b.copy_from_slice(&sp.payload[..8]);
                        self.laddr = Some(u64::from_be_bytes(b));
                    }
                    (SpinelCmd::PropValueSet, SpinelProp::MaxChildren) => {
                        self.max_children = Some(sp.payload[0]);
                    }
                    (SpinelCmd::PropValueSet, SpinelProp::MacSrcMatchEnabled) => {
                        self.src_match_enabled = sp.payload[0] != 0;
                    }
                    (SpinelCmd::PropValueInsert, SpinelProp::MacSrcMatchShortEntries) => {
                        let s = u16::from_le_bytes([sp.payload[0], sp.payload[1]]);
                        self.src_match_short.insert(s);
                    }
                    (SpinelCmd::PropValueRemove, SpinelProp::MacSrcMatchShortEntries) => {
                        let s = u16::from_le_bytes([sp.payload[0], sp.payload[1]]);
                        self.src_match_short.remove(&s);
                    }
                    (SpinelCmd::PropValueInsert, SpinelProp::MacSrcMatchExtEntries) => {
                        let mut b = [0u8; 8];
                        b.copy_from_slice(&sp.payload[..8]);
                        self.src_match_ext.insert(u64::from_be_bytes(b));
                    }
                    (SpinelCmd::PropValueRemove, SpinelProp::MacSrcMatchExtEntries) => {
                        let mut b = [0u8; 8];
                        b.copy_from_slice(&sp.payload[..8]);
                        self.src_match_ext.remove(&u64::from_be_bytes(b));
                    }
                    (SpinelCmd::PropValueSet, SpinelProp::PhyTxPower) => {
                        self.tx_power = Some(sp.payload[0] as i8);
                    }
                    (SpinelCmd::PropValueSet, SpinelProp::PhyEnabled) => {
                        self.phy_enabled = sp.payload[0] != 0;
                    }
                    (SpinelCmd::PropValueSet, SpinelProp::MacRawStreamEnabled) => {
                        self.raw_stream_enabled = sp.payload[0] != 0;
                    }
                    _ => {}
                }
            }
            return;
        }

        // StreamRaw TX frame: inspect metadata, enforce 16-slot arbiter queue & TID uniqueness.
        let inspected = inspect_stream_raw_tx(raw_spinel, true).expect("inspect StreamRaw TX");
        let ch = inspected.channel.expect("OT StreamRaw channel byte");
        assert!(
            (11..=26).contains(&ch),
            "StreamRaw TX channel byte must be 11..=26, got {ch}"
        );

        // Fire-and-forget APS ACK frames must carry TID = 0.
        if let Some(ref aps) = inspected.aps_tx {
            if aps.aps_frame_type == ApsFrameType::Ack {
                assert_eq!(
                    inspected.tid, 0,
                    "Fire-and-forget APS ACK MUST carry TID = 0, got {}",
                    inspected.tid
                );
            }
        }

        if inspected.tid != 0 {
            assert!(
                self.active_tids.insert(inspected.tid),
                "ACTIVE SPINEL TID COLLISION on TID {} (active={:?})",
                inspected.tid,
                self.active_tids
            );
        }

        let (status, use_3byte) = match self.status_mode {
            RcpStatusMode::Fixed { status, use_3byte } => (status, use_3byte),
            RcpStatusMode::HoldAll => (SPINEL_STATUS_OK, true),
        };
        let complete_at_us = match self.status_mode {
            RcpStatusMode::Fixed { .. } => now_us.saturating_add(self.tx_latency_us),
            RcpStatusMode::HoldAll => u64::MAX,
        };

        self.tx_queue.push_back(RcpQueuedTx {
            tid: inspected.tid,
            complete_at_us,
            status,
            use_3byte_status: use_3byte,
            inspected: inspected.clone(),
        });
        self.tx_history.push(inspected);
        self.max_queue_depth = self.max_queue_depth.max(self.tx_queue.len());
        assert!(
            self.tx_queue.len() <= 16,
            "MG24 16-SLOT ARBITER QUEUE OVERFLOW: depth={} > 16!",
            self.tx_queue.len()
        );
    }

    /// Drain all queued Spinel frames from `ncp` into this Virtual RCP via HDLC-Lite.
    fn pump_ncp_to_rcp<N: NvStore>(&mut self, ncp: &mut ZigbeeNcp<N>, now_us: u64) -> usize {
        let frames = ncp.drain_spinel_tx();
        let count = frames.len();
        for f in frames {
            self.ingest_spinel_via_hdlc(&f, now_us);
        }
        count
    }

    /// Deliver one RCP->NCP Spinel frame through full HDLC-Lite framing & decoding.
    fn deliver_rcp_to_ncp_via_hdlc<N: NvStore>(
        &mut self,
        ncp: &mut ZigbeeNcp<N>,
        raw_spinel: &[u8],
        now_us: u64,
    ) {
        let mut hdlc_buf = vec![0u8; raw_spinel.len() * 2 + 16];
        let hdlc_len = encode_hdlc(raw_spinel, &mut hdlc_buf).expect("HDLC encode RCP->NCP");
        self.hdlc_wire_bytes_rx += hdlc_len;
        let mut decoded = Vec::new();
        for &byte in &hdlc_buf[..hdlc_len] {
            if let Some(res) = self.rcp_to_ncp_hdlc.push_byte(byte) {
                decoded.push(res.expect("HDLC-Lite RCP->NCP valid frame").to_vec());
            }
        }
        assert_eq!(decoded.len(), 1, "HDLC-Lite RCP->NCP must decode 1 frame");
        assert_eq!(
            decoded[0].as_slice(),
            raw_spinel,
            "HDLC-Lite RCP->NCP roundtrip must be bit-exact"
        );
        let _ = ncp.feed_spinel_frame(&decoded[0], now_us);
    }

    /// Complete all queued TX frames whose `complete_at_us <= now_us`, returning them so
    /// callers can inspect transmitted frames (e.g., to synthesize OTA APS ACKs).
    fn service_due<N: NvStore>(&mut self, ncp: &mut ZigbeeNcp<N>, now_us: u64) -> Vec<RcpQueuedTx> {
        let mut completed = Vec::new();
        while let Some(front) = self.tx_queue.front() {
            if front.complete_at_us > now_us {
                break;
            }
            let item = self.tx_queue.pop_front().unwrap();
            if item.tid != 0 {
                self.active_tids.remove(&item.tid);
                let status_frame = if item.use_3byte_status && item.status <= 0xFF {
                    encode_spinel_last_status_3byte(item.tid, item.status as u8, 0, 0)
                } else {
                    encode_spinel_last_status_uint21(item.tid, item.status)
                };
                self.deliver_rcp_to_ncp_via_hdlc(ncp, &status_frame, now_us);
            }
            completed.push(item);
        }
        completed
    }

    /// Complete exactly one front tracked TX frame with an explicit `(status, use_3byte)`.
    fn complete_one_with_status<N: NvStore>(
        &mut self,
        ncp: &mut ZigbeeNcp<N>,
        status: u32,
        use_3byte: bool,
        now_us: u64,
    ) -> Option<RcpQueuedTx> {
        let item = self.tx_queue.pop_front()?;
        if item.tid != 0 {
            self.active_tids.remove(&item.tid);
            let status_frame = if use_3byte && status <= 0xFF {
                encode_spinel_last_status_3byte(item.tid, status as u8, 0, 0)
            } else {
                encode_spinel_last_status_uint21(item.tid, status)
            };
            self.deliver_rcp_to_ncp_via_hdlc(ncp, &status_frame, now_us);
        }
        Some(item)
    }

    /// Simulate an unsolicited MG24 reset (`112..=120`): wipes RCP state and delivers
    /// `PROP_VALUE_IS(LastStatus, reset_code)` with `TID = 0` over HDLC-Lite.
    fn inject_unsolicited_reset<N: NvStore>(
        &mut self,
        ncp: &mut ZigbeeNcp<N>,
        reset_code: u32,
        now_us: u64,
    ) {
        assert!(
            (SPINEL_STATUS_RESET_MIN..=SPINEL_STATUS_RESET_MAX).contains(&reset_code),
            "reset_code must be in 112..=120"
        );
        self.tx_queue.clear();
        self.active_tids.clear();
        self.phy_chan = None;
        self.pan_id = None;
        self.saddr = None;
        self.laddr = None;
        self.max_children = None;
        self.src_match_enabled = false;
        self.src_match_short.clear();
        self.src_match_ext.clear();
        self.tx_power = None;
        self.phy_enabled = false;
        self.raw_stream_enabled = false;
        self.prop_log.clear();

        let reset_frame = encode_spinel_last_status_uint21(0, reset_code);
        self.deliver_rcp_to_ncp_via_hdlc(ncp, &reset_frame, now_us);
        self.pump_ncp_to_rcp(ncp, now_us);
    }
}

// ===========================================================================
// Reusable Simulator 2: Exact-Once AF_DATA_CONFIRM Shadow Ledger
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AfRequestKind {
    AckUnicast,
    NonAckUnicast,
    Groupcast,
    Broadcast,
    InterPan,
}

impl AfRequestKind {
    fn is_legal_confirm_status(self, status: u8) -> bool {
        let s = status;
        match self {
            AfRequestKind::AckUnicast => matches!(
                s,
                x if x == ZnpStatus::Success.as_u8()
                    || x == ZnpStatus::ApsNoAck.as_u8()
                    || x == ZnpStatus::Failure.as_u8()
                    || x == ZnpStatus::BufferFull.as_u8()
            ),
            AfRequestKind::NonAckUnicast => matches!(
                s,
                x if x == ZnpStatus::Success.as_u8()
                    || x == ZnpStatus::MacNoAck.as_u8()
                    || x == ZnpStatus::MacChannelAccessFailure.as_u8()
                    || x == ZnpStatus::Failure.as_u8()
                    || x == ZnpStatus::BufferFull.as_u8()
            ),
            AfRequestKind::Groupcast | AfRequestKind::Broadcast => matches!(
                s,
                x if x == ZnpStatus::Success.as_u8()
                    || x == ZnpStatus::MacNoAck.as_u8()
                    || x == ZnpStatus::MacChannelAccessFailure.as_u8()
                    || x == ZnpStatus::Failure.as_u8()
                    || x == ZnpStatus::BufferFull.as_u8()
            ),
            AfRequestKind::InterPan => matches!(
                s,
                x if x == ZnpStatus::Success.as_u8()
                    || x == ZnpStatus::MacNoAck.as_u8()
                    || x == ZnpStatus::MacChannelAccessFailure.as_u8()
                    || x == ZnpStatus::Failure.as_u8()
                    || x == ZnpStatus::BufferFull.as_u8()
            ),
        }
    }
}

struct AfConfirmShadowLedger {
    /// Currently expected unresolved `(endpoint, trans_id)` -> request metadata.
    pending: BTreeMap<(u8, u8), AfRequestKind>,
    /// Keys dropped due to `on_host_disconnect()`; if any confirm arrives for them before
    /// being re-issued, that's a ghost confirm bug.
    disconnected_ghost_watch: BTreeSet<(u8, u8)>,
    total_accepted: usize,
    total_confirmed: usize,
    total_disconnected_cleared: usize,
    next_tid: u8,
}

impl AfConfirmShadowLedger {
    fn new() -> Self {
        Self {
            pending: BTreeMap::new(),
            disconnected_ghost_watch: BTreeSet::new(),
            total_accepted: 0,
            total_confirmed: 0,
            total_disconnected_cleared: 0,
            next_tid: 1,
        }
    }

    /// Allocate a `(ep, trans_id)` not currently pending so every in-flight confirm is
    /// unambiguously attributable to a single request.
    fn alloc_trans_id(&mut self, ep: u8) -> Option<u8> {
        for _ in 0..256 {
            let tid = self.next_tid;
            self.next_tid = self.next_tid.wrapping_add(1);
            if !self.pending.contains_key(&(ep, tid)) {
                return Some(tid);
            }
        }
        None
    }

    fn record_accepted(&mut self, ep: u8, trans_id: u8, kind: AfRequestKind) {
        self.disconnected_ghost_watch.remove(&(ep, trans_id));
        let prev = self.pending.insert((ep, trans_id), kind);
        assert!(
            prev.is_none(),
            "test harness invariant: duplicate in-flight (ep={ep}, trans_id={trans_id})"
        );
        self.total_accepted += 1;
    }

    fn observe_znp_frames(&mut self, frames: &[MtFrame], context: &str) {
        for f in frames {
            if f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
            {
                let cnf = AfDataConfirm::decode(&f.payload).expect("valid AF_DATA_CONFIRM");
                let key = (cnf.endpoint, cnf.trans_id);
                assert!(
                    !self.disconnected_ghost_watch.contains(&key),
                    "GHOST AF_DATA_CONFIRM after on_host_disconnect() at {context}: \
                     (ep={}, tid={}, status={:#04X})",
                    cnf.endpoint,
                    cnf.trans_id,
                    cnf.status
                );
                let kind = self.pending.remove(&key).unwrap_or_else(|| {
                    panic!(
                        "DUPLICATE OR UNSOLICITED AF_DATA_CONFIRM at {context}: \
                         (ep={}, tid={}, status={:#04X}) not in pending ledger (pending_len={})",
                        cnf.endpoint,
                        cnf.trans_id,
                        cnf.status,
                        self.pending.len()
                    )
                });
                assert!(
                    kind.is_legal_confirm_status(cnf.status),
                    "ILLEGAL ZnpStatus {:#04X} for {:?} at {context} (ep={}, tid={})",
                    cnf.status,
                    kind,
                    cnf.endpoint,
                    cnf.trans_id
                );
                self.total_confirmed += 1;
            }
        }
    }

    fn on_host_disconnect(&mut self) {
        self.total_disconnected_cleared += self.pending.len();
        for key in self.pending.keys().copied() {
            self.disconnected_ghost_watch.insert(key);
        }
        self.pending.clear();
    }

    fn assert_quiescent(&self, context: &str) {
        assert!(
            self.pending.is_empty(),
            "LOST/LEAKED AF_DATA_CONFIRM at {context}: {} unresolved entries: {:?}",
            self.pending.len(),
            self.pending
        );
        assert_eq!(
            self.total_accepted,
            self.total_confirmed + self.total_disconnected_cleared,
            "CONSERVATION LAW VIOLATION at {context}: accepted={} != confirmed={} + disconnected_cleared={}",
            self.total_accepted,
            self.total_confirmed,
            self.total_disconnected_cleared
        );
    }
}

// ===========================================================================
// AREA 1: Exact-Once AF_DATA_CONFIRM Conservation Law Chaos Driver & Edge Tests
// ===========================================================================

#[test]
fn chaos_exact_once_af_confirm_conservation_250_events_multi_seed() {
    for &seed in &[
        0xCAFE_BABE_0001u64,
        0xDEAD_BEEF_0002u64,
        0x1337_C0DE_0003u64,
    ] {
        let mut rng = SplitMix64::new(seed);
        let mut ncp = build_ready_ncp(true, HOME_CHANNEL);
        let mut ledger = AfConfirmShadowLedger::new();

        // Populate 6 routers (3 direct, 3 with source routes).
        let routers: Vec<(u16, u64)> = (0..6u16)
            .map(|i| (0x2001 + i, 0x0015_8D00_AAAA_0001 + u64::from(i)))
            .collect();
        let mut dev_nwk_fc: BTreeMap<u16, u32> = BTreeMap::new();
        let mut dev_nwk_seq: BTreeMap<u16, u8> = BTreeMap::new();

        for &(short, ieee) in &routers {
            add_direct_router(&mut ncp, short, ieee, 6_000 + u64::from(short & 0xFF) * 10);
            dev_nwk_fc.insert(short, 10);
            dev_nwk_seq.insert(short, 10);
        }

        // Track in-flight Spinel TX TIDs & pending OTA APS ACK opportunities.
        let mut in_flight_spinel: VecDeque<u8> = VecDeque::new();
        let mut pending_ota_acks: VecDeque<(u16, u8, u8, u16, u16, u8)> = VecDeque::new();
        let mut now_us: u64 = 100_000;

        let drain_spinel =
            |ncp: &mut ZigbeeNcp<InMemoryNvStore>,
             in_flight: &mut VecDeque<u8>,
             ota_acks: &mut VecDeque<(u16, u8, u8, u16, u16, u8)>| {
                for raw in ncp.drain_spinel_tx() {
                    if let Some(insp) = inspect_stream_raw_tx(&raw, true) {
                        if insp.tid != 0 {
                            in_flight.push_back(insp.tid);
                        }
                        if let Some(aps) = insp.aps_tx {
                            if aps.aps_frame_type == ApsFrameType::Data
                                && aps.aps_ack_req
                                && aps.nwk_dst != 0x0000
                                && aps.nwk_dst < 0xFFF8
                            {
                                ota_acks.push_back((
                                    aps.nwk_dst,
                                    aps.src_ep.unwrap_or(1),
                                    aps.dst_ep.unwrap_or(1),
                                    aps.cluster_id.unwrap_or(CLUSTER_ON_OFF),
                                    aps.profile_id.unwrap_or(PROFILE_HA),
                                    aps.aps_counter,
                                ));
                            }
                        }
                    }
                }
            };

        for step in 0..260usize {
            let ctx = format!("seed={seed:#x} step={step} now={now_us}");
            let action = rng.next_usize(100);

            match action {
                // 0..=44: Submit AF_DATA_REQUEST / EXT / SRC_RTG (ACK, non-ACK, group, bcast, Inter-PAN)
                0..=44 => {
                    let ep = [1u8, 2, 3][rng.next_usize(3)];
                    let Some(trans_id) = ledger.alloc_trans_id(ep) else {
                        now_us += 250_000;
                        ncp.tick(now_us);
                        ledger.observe_znp_frames(&decode_znp_frames(&ncp.drain_znp_tx()), &ctx);
                        drain_spinel(&mut ncp, &mut in_flight_spinel, &mut pending_ota_acks);
                        continue;
                    };
                    let variant = rng.next_usize(7);
                    let (dst_short, dst_ieee) = routers[rng.next_usize(routers.len())];
                    let payload = vec![0x01, (step & 0xFF) as u8, 0x02];

                    let (mt_frame, kind) = match variant {
                        // Short unicast with AF_ACK_REQUEST
                        0 => (
                            AfDataRequest {
                                dst_addr: dst_short,
                                dst_endpoint: 1,
                                src_endpoint: ep,
                                cluster_id: CLUSTER_ON_OFF,
                                trans_id,
                                options: AF_OPT_ACK_REQUEST,
                                radius: 10,
                                data: payload,
                            }
                            .to_frame(),
                            AfRequestKind::AckUnicast,
                        ),
                        // Short unicast non-ACK
                        1 => (
                            AfDataRequest {
                                dst_addr: dst_short,
                                dst_endpoint: 1,
                                src_endpoint: ep,
                                cluster_id: CLUSTER_ON_OFF,
                                trans_id,
                                options: 0x00,
                                radius: 10,
                                data: payload,
                            }
                            .to_frame(),
                            AfRequestKind::NonAckUnicast,
                        ),
                        // AF_DATA_REQUEST_SRC_RTG (ACK or non-ACK)
                        2 => {
                            let ack = rng.next_bool();
                            let relay = routers[rng.next_usize(routers.len())].0;
                            (
                                AfDataRequestSrcRtg {
                                    dst_addr: dst_short,
                                    dst_endpoint: 1,
                                    src_endpoint: ep,
                                    cluster_id: CLUSTER_ON_OFF,
                                    trans_id,
                                    options: if ack { AF_OPT_ACK_REQUEST } else { 0x00 },
                                    radius: 10,
                                    relay_list: if relay != dst_short {
                                        vec![relay]
                                    } else {
                                        vec![]
                                    },
                                    data: payload,
                                }
                                .to_frame(),
                                if ack {
                                    AfRequestKind::AckUnicast
                                } else {
                                    AfRequestKind::NonAckUnicast
                                },
                            )
                        }
                        // AF_DATA_REQUEST_EXT IEEE unicast (0x03)
                        3 => {
                            let ack = rng.next_bool();
                            (
                                AfDataRequestExt {
                                    dst_addr_mode: 0x03,
                                    dst_addr: dst_ieee.to_le_bytes(),
                                    dst_endpoint: 1,
                                    dst_pan_id: 0,
                                    src_endpoint: ep,
                                    cluster_id: CLUSTER_ON_OFF,
                                    trans_id,
                                    options: if ack { AF_OPT_ACK_REQUEST } else { 0x00 },
                                    radius: 10,
                                    data: payload,
                                }
                                .to_frame(),
                                if ack {
                                    AfRequestKind::AckUnicast
                                } else {
                                    AfRequestKind::NonAckUnicast
                                },
                            )
                        }
                        // Groupcast (0x01)
                        4 => {
                            let mut gaddr = [0u8; 8];
                            gaddr[0..2].copy_from_slice(&0x0005u16.to_le_bytes());
                            (
                                AfDataRequestExt {
                                    dst_addr_mode: 0x01,
                                    dst_addr: gaddr,
                                    dst_endpoint: 0xFF,
                                    dst_pan_id: 0,
                                    src_endpoint: ep,
                                    cluster_id: CLUSTER_ON_OFF,
                                    trans_id,
                                    options: 0x00,
                                    radius: 10,
                                    data: payload,
                                }
                                .to_frame(),
                                AfRequestKind::Groupcast,
                            )
                        }
                        // Broadcast (0x0F)
                        5 => {
                            let mut baddr = [0u8; 8];
                            baddr[0..2].copy_from_slice(&0xFFFDu16.to_le_bytes());
                            (
                                AfDataRequestExt {
                                    dst_addr_mode: 0x0F,
                                    dst_addr: baddr,
                                    dst_endpoint: 0xFF,
                                    dst_pan_id: 0,
                                    src_endpoint: ep,
                                    cluster_id: CLUSTER_ON_OFF,
                                    trans_id,
                                    options: 0x00,
                                    radius: 10,
                                    data: payload,
                                }
                                .to_frame(),
                                AfRequestKind::Broadcast,
                            )
                        }
                        // Inter-PAN (dst_ep = 0xFE)
                        _ => (
                            AfDataRequestExt {
                                dst_addr_mode: 0x0F,
                                dst_addr: [0xFF, 0xFF, 0, 0, 0, 0, 0, 0],
                                dst_endpoint: 0xFE,
                                dst_pan_id: 0xFFFF,
                                src_endpoint: 12,
                                cluster_id: CLUSTER_TOUCHLINK,
                                trans_id,
                                options: 0x00,
                                radius: 1,
                                data: vec![0x11, 0x01, 0x00, 0x12, 0x34, 0x56, 0x78],
                            }
                            .to_frame(),
                            AfRequestKind::InterPan,
                        ),
                    };

                    let req_ep = if kind == AfRequestKind::InterPan {
                        12
                    } else {
                        ep
                    };
                    // Ensure key not already pending (for ep=12 Inter-PAN).
                    if ledger.pending.contains_key(&(req_ep, trans_id)) {
                        continue;
                    }
                    ledger.record_accepted(req_ep, trans_id, kind);
                    ncp.feed_znp_bytes(&mt_frame.encode(), now_us);
                    let rsps = decode_znp_frames(&ncp.drain_znp_tx());
                    // Verify SRSP was emitted with Success.
                    let srsp = rsps
                        .iter()
                        .find(|f| f.cmd_type == MtCmdType::Srsp && f.subsys == MtSubsys::Af)
                        .expect("AF_DATA_REQUEST* must emit SRSP");
                    assert_eq!(
                        srsp.payload,
                        vec![ZnpStatus::Success.as_u8()],
                        "SRSP must be Success at {ctx}"
                    );
                    ledger.observe_znp_frames(&rsps, &ctx);
                    drain_spinel(&mut ncp, &mut in_flight_spinel, &mut pending_ota_acks);
                }

                // 45..=69: Simulated MG24 LAST_STATUS (1-byte & 3-byte uint21; OK/NO_ACK/CCA/DROPPED/NOMEM)
                45..=69 => {
                    if let Some(tid) = in_flight_spinel.pop_front() {
                        let status = match rng.next_usize(6) {
                            0 | 1 => SPINEL_STATUS_OK,
                            2 => SPINEL_STATUS_NO_ACK,
                            3 => SPINEL_STATUS_CCA_FAILURE,
                            4 => SPINEL_STATUS_DROPPED,
                            _ => SPINEL_STATUS_NOMEM,
                        };
                        let frame = if rng.next_bool() {
                            encode_spinel_last_status_3byte(tid, status as u8, 0, 0)
                        } else {
                            encode_spinel_last_status_uint21(tid, status)
                        };
                        let _ = ncp.feed_spinel_frame(&frame, now_us);
                        ledger.observe_znp_frames(&decode_znp_frames(&ncp.drain_znp_tx()), &ctx);
                        drain_spinel(&mut ncp, &mut in_flight_spinel, &mut pending_ota_acks);
                    }
                }

                // 70..=81: OTA APS ACK for an in-flight ACK-requested unicast
                70..=81 => {
                    if let Some((dst_short, src_ep, dst_ep, cluster_id, profile_id, aps_cnt)) =
                        pending_ota_acks.pop_front()
                    {
                        if let Some(&(_, ieee)) = routers.iter().find(|&&(s, _)| s == dst_short) {
                            let fc = dev_nwk_fc.entry(dst_short).or_insert(10);
                            *fc += 1;
                            let seq = dev_nwk_seq.entry(dst_short).or_insert(10);
                            *seq = seq.wrapping_add(1);
                            let psdu = build_encrypted_aps_ack_psdu(
                                TEST_PAN_ID,
                                dst_short,
                                ieee,
                                *fc,
                                *seq,
                                src_ep,
                                dst_ep,
                                cluster_id,
                                profile_id,
                                aps_cnt,
                            );
                            let sp = wrap_stream_raw_rx(&psdu, None);
                            let _ = ncp.feed_spinel_frame(&sp, now_us);
                            ledger
                                .observe_znp_frames(&decode_znp_frames(&ncp.drain_znp_tx()), &ctx);
                            drain_spinel(&mut ncp, &mut in_flight_spinel, &mut pending_ota_acks);
                        }
                    }
                }

                // 82..=86: Unsolicited MG24 Reset (112..=120)
                82..=86 => {
                    let reset_code = SPINEL_STATUS_RESET_MIN + (rng.next_usize(9) as u32);
                    in_flight_spinel.clear();
                    let frame = encode_spinel_last_status_uint21(0, reset_code);
                    let _ = ncp.feed_spinel_frame(&frame, now_us);
                    ledger.observe_znp_frames(&decode_znp_frames(&ncp.drain_znp_tx()), &ctx);
                    drain_spinel(&mut ncp, &mut in_flight_spinel, &mut pending_ota_acks);
                }

                // 87..=90: DeviceLeft (rejoin=false or rejoin=true) + re-import if left permanently
                87..=90 => {
                    let (short, ieee) = routers[rng.next_usize(routers.len())];
                    let rejoin = rng.next_bool();
                    let fc = dev_nwk_fc.entry(short).or_insert(10);
                    *fc += 1;
                    let seq = dev_nwk_seq.entry(short).or_insert(10);
                    *seq = seq.wrapping_add(1);
                    let psdu =
                        build_encrypted_nwk_leave_psdu(TEST_PAN_ID, short, ieee, *fc, *seq, rejoin);
                    let sp = wrap_stream_raw_rx(&psdu, None);
                    let _ = ncp.feed_spinel_frame(&sp, now_us);
                    ledger.observe_znp_frames(&decode_znp_frames(&ncp.drain_znp_tx()), &ctx);
                    drain_spinel(&mut ncp, &mut in_flight_spinel, &mut pending_ota_acks);
                    if !rejoin {
                        // Re-add device so future steps can address it by IEEE or short.
                        ncp.host_mut()
                            .unwrap()
                            .import_backup_device(short, ieee, None);
                    }
                }

                // 91..=93: Host disconnect
                91..=93 => {
                    ncp.on_host_disconnect();
                    ledger.on_host_disconnect();
                    let _ = ncp.drain_spinel_tx();
                }

                // 94..=99: Virtual clock jump (50 ms to 16 s)
                _ => {
                    let jump_us = match rng.next_usize(4) {
                        0 => 50_000,
                        1 => 500_000,
                        2 => 2_500_000,
                        _ => 16_000_000,
                    };
                    now_us += jump_us;
                    ncp.tick(now_us);
                    ledger.observe_znp_frames(&decode_znp_frames(&ncp.drain_znp_tx()), &ctx);
                    drain_spinel(&mut ncp, &mut in_flight_spinel, &mut pending_ota_acks);
                }
            }

            // Small monotonic time progression between steps.
            now_us += 25_000;
            ncp.tick(now_us);
            ledger.observe_znp_frames(&decode_znp_frames(&ncp.drain_znp_tx()), &ctx);
            drain_spinel(&mut ncp, &mut in_flight_spinel, &mut pending_ota_acks);
        }

        // Quiescence phase: service any remaining in-flight Spinel TXs and advance clock past
        // both 2 s Spinel TX timeout and 15 s AF confirm timeout until the NCP is completely idle.
        for q in 0..40u64 {
            while let Some(tid) = in_flight_spinel.pop_front() {
                let frame = encode_spinel_last_status_3byte(tid, SPINEL_STATUS_OK as u8, 0, 0);
                let _ = ncp.feed_spinel_frame(&frame, now_us);
                ledger.observe_znp_frames(
                    &decode_znp_frames(&ncp.drain_znp_tx()),
                    &format!("seed={seed:#x} quiescence-status={q}"),
                );
                drain_spinel(&mut ncp, &mut in_flight_spinel, &mut pending_ota_acks);
            }
            now_us += 1_000_000;
            ncp.tick(now_us);
            let ctx = format!("seed={seed:#x} quiescence={q}");
            ledger.observe_znp_frames(&decode_znp_frames(&ncp.drain_znp_tx()), &ctx);
            drain_spinel(&mut ncp, &mut in_flight_spinel, &mut pending_ota_acks);
        }
        // Final 3 s idle settle with no new Spinel TXs so any 2 s TX timeout also clears.
        now_us += 3_000_000;
        ncp.tick(now_us);
        ledger.observe_znp_frames(
            &decode_znp_frames(&ncp.drain_znp_tx()),
            &format!("seed={seed:#x} final-settle"),
        );
        drain_spinel(&mut ncp, &mut in_flight_spinel, &mut pending_ota_acks);
        while let Some(tid) = in_flight_spinel.pop_front() {
            let frame = encode_spinel_last_status_3byte(tid, SPINEL_STATUS_OK as u8, 0, 0);
            let _ = ncp.feed_spinel_frame(&frame, now_us);
            ledger.observe_znp_frames(
                &decode_znp_frames(&ncp.drain_znp_tx()),
                &format!("seed={seed:#x} final-drain"),
            );
        }

        assert!(
            ledger.total_accepted >= 70,
            "seed={seed:#x}: expected substantial AF traffic, got {}",
            ledger.total_accepted
        );
        ledger.assert_quiescent(&format!("seed={seed:#x} final"));

        // Verify zero leaked Spinel TIDs after quiescence: all 15 Inter-PAN frames must be
        // accepted without hitting the 15-TID BufferFull gate!
        for i in 0..15u8 {
            let req = AfDataRequestExt {
                dst_addr_mode: 0x0F,
                dst_addr: [0xFF, 0xFF, 0, 0, 0, 0, 0, 0],
                dst_endpoint: 0xFE,
                dst_pan_id: 0xFFFF,
                src_endpoint: 12,
                cluster_id: CLUSTER_TOUCHLINK,
                trans_id: 200 + i,
                options: 0x00,
                radius: 1,
                data: vec![0x11, i, 0x00],
            };
            ncp.feed_znp_bytes(&req.to_frame().encode(), now_us + u64::from(i) * 100);
            let rsps = decode_znp_frames(&ncp.drain_znp_tx());
            assert!(
                !rsps.iter().any(|f| f.subsys == MtSubsys::Af
                    && f.cmd1 == af_cmd::DATA_CONFIRM
                    && AfDataConfirm::decode(&f.payload).unwrap().status
                        == ZnpStatus::BufferFull.as_u8()),
                "seed={seed:#x}: leaked Spinel TID detected at probe {i}/15"
            );
        }
    }
}

#[test]
fn af_opt_en_security_0x40_fails_closed_all_request_variants() {
    let mut ncp = build_ready_ncp(true, HOME_CHANNEL);
    let dev_short = 0x2201u16;
    let dev_ieee = 0x0015_8D00_2201_0001u64;
    add_direct_router(&mut ncp, dev_short, dev_ieee, 6_000);

    let cases: Vec<(&str, MtFrame, u8, u8)> = vec![
        (
            "AF_DATA_REQUEST non-ACK + EN_SECURITY",
            AfDataRequest {
                dst_addr: dev_short,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: 0x11,
                options: AF_OPT_EN_SECURITY,
                radius: 10,
                data: vec![0x01, 0x01, 0x01],
            }
            .to_frame(),
            1,
            0x11,
        ),
        (
            "AF_DATA_REQUEST ACK + EN_SECURITY",
            AfDataRequest {
                dst_addr: dev_short,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: 0x12,
                options: AF_OPT_ACK_REQUEST | AF_OPT_EN_SECURITY,
                radius: 10,
                data: vec![0x01, 0x02, 0x01],
            }
            .to_frame(),
            1,
            0x12,
        ),
        (
            "AF_DATA_REQUEST_EXT IEEE + EN_SECURITY",
            AfDataRequestExt {
                dst_addr_mode: 0x03,
                dst_addr: dev_ieee.to_le_bytes(),
                dst_endpoint: 1,
                dst_pan_id: 0,
                src_endpoint: 2,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: 0x13,
                options: AF_OPT_EN_SECURITY,
                radius: 10,
                data: vec![0x01, 0x03, 0x01],
            }
            .to_frame(),
            2,
            0x13,
        ),
        (
            "AF_DATA_REQUEST_SRC_RTG + EN_SECURITY",
            AfDataRequestSrcRtg {
                dst_addr: dev_short,
                dst_endpoint: 1,
                src_endpoint: 3,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: 0x14,
                options: AF_OPT_EN_SECURITY,
                radius: 10,
                relay_list: vec![0x3001],
                data: vec![0x01, 0x04, 0x01],
            }
            .to_frame(),
            3,
            0x14,
        ),
    ];

    let mut now_us = 20_000u64;
    for (label, frame, exp_ep, exp_tid) in cases {
        now_us += 10_000;
        ncp.feed_znp_bytes(&frame.encode(), now_us);
        let rsps = decode_znp_frames(&ncp.drain_znp_tx());
        let cnfs: Vec<AfDataConfirm> = rsps
            .iter()
            .filter(|f| {
                f.cmd_type == MtCmdType::Areq
                    && f.subsys == MtSubsys::Af
                    && f.cmd1 == af_cmd::DATA_CONFIRM
            })
            .map(|f| AfDataConfirm::decode(&f.payload).unwrap())
            .collect();
        assert_eq!(cnfs.len(), 1, "{label}: expected exactly 1 AF_DATA_CONFIRM");
        assert_eq!(
            cnfs[0].status,
            ZnpStatus::ApsSecurityFail.as_u8(),
            "{label}: must fail closed with ApsSecurityFail (0xAD)"
        );
        assert_eq!(cnfs[0].endpoint, exp_ep);
        assert_eq!(cnfs[0].trans_id, exp_tid);
        assert!(
            ncp.drain_spinel_tx().is_empty(),
            "{label}: zero Spinel TX frames may be emitted on AF_OPT_EN_SECURITY fail-closed"
        );
    }
}

#[test]
fn af_opt_skip_routing_0x80_exact_mtu_boundary_and_nwk_frame() {
    let mut ncp = build_ready_ncp(true, HOME_CHANNEL);
    let dst_short = 0x2301u16;
    let dst_ieee = 0x0015_8D00_2301_0001u64;
    let relay1 = 0x3301u16;
    let relay2 = 0x3302u16;
    add_direct_router(&mut ncp, dst_short, dst_ieee, 6_000);
    add_direct_router(&mut ncp, relay1, 0x0015_8D00_3301_0001, 6_100);
    add_direct_router(&mut ncp, relay2, 0x0015_8D00_3302_0001, 6_200);

    // Seed a 2-hop source route (adds 2 + 2*2 = 6 bytes of NWK source-route subframe).
    ncp.host_mut()
        .unwrap()
        .seed_source_route(dst_short, &[relay1, relay2], 7_000);

    let max_with_sr = ncp
        .host()
        .unwrap()
        .max_unicast_payload_len_with_options(dst_short, false);
    let max_skip_sr = ncp
        .host()
        .unwrap()
        .max_unicast_payload_len_with_options(dst_short, true);
    assert!(
        max_skip_sr >= max_with_sr + 6,
        "SKIP_ROUTING must reclaim >= 6 B of 2-hop source-route overhead: \
         max_with_sr={max_with_sr}, max_skip_sr={max_skip_sr}"
    );

    let mut now_us = 20_000u64;

    // 1. max_with_sr WITHOUT skip_routing -> accepted, carries source route.
    ncp.feed_znp_bytes(
        &AfDataRequest {
            dst_addr: dst_short,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x30,
            options: 0x00,
            radius: 10,
            data: vec![0xAA; max_with_sr],
        }
        .to_frame()
        .encode(),
        now_us,
    );
    let _ = ncp.drain_znp_tx();
    let tx1 = ncp.drain_spinel_tx();
    assert_eq!(tx1.len(), 1, "max_with_sr payload must emit 1 Spinel TX");
    let insp1 = inspect_stream_raw_tx(&tx1[0], true).expect("valid StreamRaw TX");
    assert!(insp1.psdu.len() <= MAX_PSDU_LEN);
    let aps1 = insp1.aps_tx.expect("decoded NWK/APS");
    assert!(
        aps1.has_source_route,
        "without SKIP_ROUTING must include source route"
    );
    assert_eq!(
        aps1.mac_dst, relay2,
        "first hop must be last relay in source route"
    );
    // Complete TID
    let _ = ncp.feed_spinel_frame(
        &encode_spinel_last_status_3byte(insp1.tid, 0, 0, 0),
        now_us + 1_000,
    );
    let _ = ncp.drain_znp_tx();

    // 2. max_with_sr + 1 WITHOUT skip_routing -> immediate InvalidParam, zero Spinel TX.
    now_us += 50_000;
    ncp.feed_znp_bytes(
        &AfDataRequest {
            dst_addr: dst_short,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x31,
            options: 0x00,
            radius: 10,
            data: vec![0xBB; max_with_sr + 1],
        }
        .to_frame()
        .encode(),
        now_us,
    );
    let rsps2 = decode_znp_frames(&ncp.drain_znp_tx());
    let cnf2 = rsps2
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
        })
        .map(|f| AfDataConfirm::decode(&f.payload).unwrap())
        .expect("max_with_sr + 1 must emit immediate AF_DATA_CONFIRM");
    assert_eq!(cnf2.status, ZnpStatus::InvalidParam.as_u8());
    assert!(ncp.drain_spinel_tx().is_empty());

    // 3. max_skip_sr WITH AF_OPT_SKIP_ROUTING (0x80) -> accepted, NO source route, direct MAC dst.
    now_us += 50_000;
    ncp.feed_znp_bytes(
        &AfDataRequest {
            dst_addr: dst_short,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x32,
            options: AF_OPT_SKIP_ROUTING,
            radius: 10,
            data: vec![0xCC; max_skip_sr],
        }
        .to_frame()
        .encode(),
        now_us,
    );
    let _ = ncp.drain_znp_tx();
    let tx3 = ncp.drain_spinel_tx();
    assert_eq!(
        tx3.len(),
        1,
        "max_skip_sr with SKIP_ROUTING must emit 1 Spinel TX"
    );
    let insp3 = inspect_stream_raw_tx(&tx3[0], true).expect("valid StreamRaw TX");
    assert!(insp3.psdu.len() <= MAX_PSDU_LEN);
    let aps3 = insp3.aps_tx.expect("decoded NWK/APS");
    assert!(
        !aps3.has_source_route,
        "AF_OPT_SKIP_ROUTING must suppress source route"
    );
    assert_eq!(
        aps3.mac_dst, dst_short,
        "AF_OPT_SKIP_ROUTING must transmit directly to dst_short"
    );
    let _ = ncp.feed_spinel_frame(
        &encode_spinel_last_status_3byte(insp3.tid, 0, 0, 0),
        now_us + 1_000,
    );
    let _ = ncp.drain_znp_tx();

    // 4. max_skip_sr + 1 WITH AF_OPT_SKIP_ROUTING (0x80) -> immediate InvalidParam, zero Spinel TX.
    now_us += 50_000;
    ncp.feed_znp_bytes(
        &AfDataRequest {
            dst_addr: dst_short,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 0x33,
            options: AF_OPT_SKIP_ROUTING,
            radius: 10,
            data: vec![0xDD; max_skip_sr + 1],
        }
        .to_frame()
        .encode(),
        now_us,
    );
    let rsps4 = decode_znp_frames(&ncp.drain_znp_tx());
    let cnf4 = rsps4
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
        })
        .map(|f| AfDataConfirm::decode(&f.payload).unwrap())
        .expect("max_skip_sr + 1 must emit immediate AF_DATA_CONFIRM");
    assert_eq!(cnf4.status, ZnpStatus::InvalidParam.as_u8());
    assert!(ncp.drain_spinel_tx().is_empty());
}

#[test]
fn af_trans_id_wraparound_256_and_cross_endpoint_reuse() {
    let mut ncp = build_ready_ncp(true, HOME_CHANNEL);
    let dev_short = 0x2401u16;
    let dev_ieee = 0x0015_8D00_2401_0001u64;
    add_direct_router(&mut ncp, dev_short, dev_ieee, 6_000);

    let mut rcp = VirtualMultiPanRcp::new(1_000);
    let mut ledger = AfConfirmShadowLedger::new();
    let mut now_us = 20_000u64;

    // 1. Wrap trans_id through 0x00..=0xFF and back around (300 consecutive requests).
    for i in 0..300u16 {
        let tid = (i & 0xFF) as u8;
        let ep = 1u8;
        ledger.record_accepted(ep, tid, AfRequestKind::NonAckUnicast);
        ncp.feed_znp_bytes(
            &AfDataRequest {
                dst_addr: dev_short,
                dst_endpoint: 1,
                src_endpoint: ep,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: tid,
                options: 0x00,
                radius: 10,
                data: vec![0x01, tid, 0x00],
            }
            .to_frame()
            .encode(),
            now_us,
        );
        ledger.observe_znp_frames(&decode_znp_frames(&ncp.drain_znp_tx()), "wraparound submit");
        rcp.pump_ncp_to_rcp(&mut ncp, now_us);
        now_us += 25_000;
        rcp.service_due(&mut ncp, now_us);
        ncp.tick(now_us);
        ledger.observe_znp_frames(
            &decode_znp_frames(&ncp.drain_znp_tx()),
            "wraparound service",
        );
    }
    ledger.assert_quiescent("300 wraparound requests");

    // 2. Concurrent identical trans_id (0x42) across endpoints 1, 2, and 3 with AF_ACK_REQUEST.
    let shared_tid = 0x42u8;
    let mut sent_aps_counters: Vec<(u8, u8)> = Vec::new();
    for ep in [1u8, 2, 3] {
        ledger.record_accepted(ep, shared_tid, AfRequestKind::AckUnicast);
        ncp.feed_znp_bytes(
            &AfDataRequest {
                dst_addr: dev_short,
                dst_endpoint: 1,
                src_endpoint: ep,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: shared_tid,
                options: AF_OPT_ACK_REQUEST,
                radius: 10,
                data: vec![0x01, ep, 0x01],
            }
            .to_frame()
            .encode(),
            now_us,
        );
        ledger.observe_znp_frames(&decode_znp_frames(&ncp.drain_znp_tx()), "cross-ep submit");
        rcp.pump_ncp_to_rcp(&mut ncp, now_us);
        now_us += 25_000;
        let done = rcp.service_due(&mut ncp, now_us);
        for item in done {
            if let Some(aps) = item.inspected.aps_tx {
                if aps.aps_frame_type == ApsFrameType::Data && aps.aps_ack_req {
                    sent_aps_counters.push((aps.src_ep.unwrap(), aps.aps_counter));
                }
            }
        }
        ncp.tick(now_us);
        ledger.observe_znp_frames(&decode_znp_frames(&ncp.drain_znp_tx()), "cross-ep tx done");
    }
    assert_eq!(
        sent_aps_counters.len(),
        3,
        "all 3 cross-endpoint ACK unicasts must transmit"
    );

    // Deliver OTA APS ACKs in reverse order (ep 3, ep 2, ep 1) and verify exact per-ep resolution.
    let mut fc = 50u32;
    let mut seq = 50u8;
    for &(ep, aps_cnt) in sent_aps_counters.iter().rev() {
        fc += 1;
        seq = seq.wrapping_add(1);
        now_us += 10_000;
        let psdu = build_encrypted_aps_ack_psdu(
            TEST_PAN_ID,
            dev_short,
            dev_ieee,
            fc,
            seq,
            ep,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            aps_cnt,
        );
        let sp = wrap_stream_raw_rx(&psdu, None);
        rcp.deliver_rcp_to_ncp_via_hdlc(&mut ncp, &sp, now_us);
        let rsps = decode_znp_frames(&ncp.drain_znp_tx());
        let cnfs: Vec<AfDataConfirm> = rsps
            .iter()
            .filter(|f| {
                f.cmd_type == MtCmdType::Areq
                    && f.subsys == MtSubsys::Af
                    && f.cmd1 == af_cmd::DATA_CONFIRM
            })
            .map(|f| AfDataConfirm::decode(&f.payload).unwrap())
            .collect();
        assert_eq!(cnfs.len(), 1);
        assert_eq!(
            cnfs[0].endpoint, ep,
            "APS ACK must resolve exact endpoint {ep}"
        );
        assert_eq!(cnfs[0].trans_id, shared_tid);
        assert_eq!(cnfs[0].status, ZnpStatus::Success.as_u8());
        ledger.observe_znp_frames(&rsps, "cross-ep ack");
    }
    ledger.assert_quiescent("cross-endpoint trans_id reuse");
}

// ===========================================================================
// AREA 2: Deterministic Virtual 16-Slot MultiPAN RCP Simulator & HDLC-Lite
// ===========================================================================

#[test]
fn virtual_rcp_16_slot_burst_30_devices_sed_polls_and_concurrent_aps_acks() {
    let mut ncp = build_ready_ncp(true, HOME_CHANNEL);
    let mut rcp = VirtualMultiPanRcp::new(5_000);
    let mut ledger = AfConfirmShadowLedger::new();

    // 24 direct routers + 6 sleepy end devices = 30 devices.
    let mut routers = Vec::new();
    for i in 0..24u16 {
        let short = 0x3001 + i;
        let ieee = 0x0015_8D00_3000_0001 + u64::from(i);
        add_direct_router(&mut ncp, short, ieee, 6_000 + u64::from(i) * 50);
        routers.push((short, ieee));
    }
    let mut seds = Vec::new();
    for i in 0..6u16 {
        let short = 0x4001 + i;
        let ieee = 0x0015_8D00_4000_0001 + u64::from(i);
        add_sleepy_end_device(&mut ncp, short, ieee);
        seds.push((short, ieee));
    }

    let mut now_us = 100_000u64;

    // Submit a simultaneous 30-device ZNP burst (mix of ACK-requested and non-ACK).
    for (idx, &(short, _)) in routers.iter().enumerate() {
        let ack = idx % 2 == 0;
        let tid = ledger.alloc_trans_id(1).unwrap();
        ledger.record_accepted(
            1,
            tid,
            if ack {
                AfRequestKind::AckUnicast
            } else {
                AfRequestKind::NonAckUnicast
            },
        );
        ncp.feed_znp_bytes(
            &AfDataRequest {
                dst_addr: short,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: tid,
                options: if ack { AF_OPT_ACK_REQUEST } else { 0x00 },
                radius: 10,
                data: vec![0x01, idx as u8, 0x01],
            }
            .to_frame()
            .encode(),
            now_us,
        );
        ledger.observe_znp_frames(
            &decode_znp_frames(&ncp.drain_znp_tx()),
            "30-dev router burst",
        );
        rcp.pump_ncp_to_rcp(&mut ncp, now_us);
    }

    for (idx, &(short, _)) in seds.iter().enumerate() {
        let tid = ledger.alloc_trans_id(1).unwrap();
        ledger.record_accepted(1, tid, AfRequestKind::NonAckUnicast);
        ncp.feed_znp_bytes(
            &AfDataRequest {
                dst_addr: short,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: tid,
                options: 0x00,
                radius: 10,
                data: vec![0x01, 0x80 + idx as u8, 0x01],
            }
            .to_frame()
            .encode(),
            now_us,
        );
        ledger.observe_znp_frames(&decode_znp_frames(&ncp.drain_znp_tx()), "30-dev sed burst");
        rcp.pump_ncp_to_rcp(&mut ncp, now_us);
    }

    // Drive virtual clock in 20 ms ticks, interleaving:
    // - RCP servicing due TX frames (with 5 ms latency)
    // - Synthesizing OTA APS ACKs for router ACK-requested frames
    // - Concurrent incoming ZCL frames with `ack_request = true` (forcing fire-and-forget TID=0 APS ACKs)
    // - SED MAC Data Request (0x04) indirect polls
    let mut sed_delivered: BTreeSet<u16> = BTreeSet::new();
    let mut router_fc = 20u32;
    let mut poll_seq = 1u8;
    let mut inbound_ack_zcl_sent = 0usize;

    for step in 0..80usize {
        now_us += 20_000;
        let completed = rcp.service_due(&mut ncp, now_us);
        for item in &completed {
            if let Some(ref aps) = item.inspected.aps_tx {
                if aps.aps_frame_type == ApsFrameType::Data {
                    if seds.iter().any(|&(s, _)| s == aps.nwk_dst) {
                        sed_delivered.insert(aps.nwk_dst);
                    }
                    if aps.aps_ack_req {
                        if let Some(&(_, ieee)) = routers.iter().find(|&&(s, _)| s == aps.nwk_dst) {
                            router_fc += 1;
                            let ack_psdu = build_encrypted_aps_ack_psdu(
                                TEST_PAN_ID,
                                aps.nwk_dst,
                                ieee,
                                router_fc,
                                (router_fc & 0xFF) as u8,
                                aps.src_ep.unwrap_or(1),
                                aps.dst_ep.unwrap_or(1),
                                aps.cluster_id.unwrap_or(CLUSTER_ON_OFF),
                                aps.profile_id.unwrap_or(PROFILE_HA),
                                aps.aps_counter,
                            );
                            let sp = wrap_stream_raw_rx(&ack_psdu, None);
                            rcp.deliver_rcp_to_ncp_via_hdlc(&mut ncp, &sp, now_us + 500);
                        }
                    }
                }
            }
        }

        // Interleave concurrent incoming ACK-requested ZCL frames from routers -> forces
        // coordinator to emit immediate fire-and-forget APS ACKs (asserted TID = 0 by Virtual RCP!).
        if step < 12 {
            let (r_short, r_ieee) = routers[step];
            router_fc += 1;
            let zcl_psdu = build_encrypted_zcl_psdu(
                TEST_PAN_ID,
                r_short,
                r_ieee,
                router_fc,
                (router_fc & 0xFF) as u8,
                (100 + step) as u8,
                true, // ack_request = true -> coordinator must send immediate APS ACK with TID = 0
                &[0x18, step as u8, 0x0A, 0x00, 0x00, 0x10, 0x01],
            );
            let sp = wrap_stream_raw_rx(&zcl_psdu, None);
            rcp.deliver_rcp_to_ncp_via_hdlc(&mut ncp, &sp, now_us + 1_000);
            inbound_ack_zcl_sent += 1;
        }

        // Interleave SED indirect polls once SEDs have queued frames.
        if (5..40).contains(&step) {
            let (sed_short, _) = seds[step % seds.len()];
            poll_seq = poll_seq.wrapping_add(1);
            let poll_psdu = build_mac_data_request_psdu(TEST_PAN_ID, sed_short, poll_seq);
            let sp = wrap_stream_raw_rx(&poll_psdu, None);
            rcp.deliver_rcp_to_ncp_via_hdlc(&mut ncp, &sp, now_us + 1_500);
        }

        ncp.tick(now_us + 2_000);
        ledger.observe_znp_frames(&decode_znp_frames(&ncp.drain_znp_tx()), "30-dev tick");
        rcp.pump_ncp_to_rcp(&mut ncp, now_us + 2_000);
    }

    // Drain any remaining in-flight frames.
    for _ in 0..10 {
        now_us += 50_000;
        let completed = rcp.service_due(&mut ncp, now_us);
        for item in &completed {
            if let Some(ref aps) = item.inspected.aps_tx {
                if aps.aps_frame_type == ApsFrameType::Data
                    && seds.iter().any(|&(s, _)| s == aps.nwk_dst)
                {
                    sed_delivered.insert(aps.nwk_dst);
                }
            }
        }
        ncp.tick(now_us);
        ledger.observe_znp_frames(&decode_znp_frames(&ncp.drain_znp_tx()), "30-dev drain");
        rcp.pump_ncp_to_rcp(&mut ncp, now_us);
    }

    assert!(
        rcp.max_queue_depth <= 16,
        "16-slot arbiter queue violated: max_depth={}",
        rcp.max_queue_depth
    );
    assert!(
        rcp.tx_history.iter().any(|t| t
            .aps_tx
            .as_ref()
            .is_some_and(|a| a.aps_frame_type == ApsFrameType::Ack)),
        "expected coordinator fire-and-forget APS ACKs (sent {inbound_ack_zcl_sent} ACK-req ZCLs)"
    );
    assert_eq!(
        sed_delivered.len(),
        seds.len(),
        "all 6 SEDs must receive their indirect frames on poll; delivered={sed_delivered:?}"
    );
    assert!(rcp.hdlc_wire_bytes_tx > 0 && rcp.hdlc_wire_bytes_rx > 0);
    ledger.assert_quiescent("30-device burst + SED polls + concurrent APS ACKs");
}

#[test]
fn virtual_rcp_mid_burst_unsolicited_resets_112_to_120_ordered_recovery_and_src_match() {
    for reset_code in SPINEL_STATUS_RESET_MIN..=SPINEL_STATUS_RESET_MAX {
        let mut ncp = build_ready_ncp(true, HOME_CHANNEL);
        let mut rcp = VirtualMultiPanRcp::new(10_000);
        let mut ledger = AfConfirmShadowLedger::new();

        // Configure TX power so we verify PhyTxPower restoration in the exact recovery sequence.
        ncp.feed_znp_bytes(
            &SysSetTxPowerReq { tx_power: 10 }.to_frame().encode(),
            6_000,
        );
        let _ = ncp.drain_znp_tx();
        rcp.pump_ncp_to_rcp(&mut ncp, 6_000);
        // Simulate MG24 clamped PhyTxPower readback (8 dBm).
        let txp_rsp = {
            let sp = SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::PhyTxPower),
                payload: &[8u8],
            };
            let mut buf = vec![0u8; 16];
            let n = encode_spinel_frame(&sp, &mut buf).unwrap();
            buf.truncate(n);
            buf
        };
        rcp.deliver_rcp_to_ncp_via_hdlc(&mut ncp, &txp_rsp, 6_100);

        let rtr_short = 0x3501u16;
        let rtr_ieee = 0x0015_8D00_3501_0001u64;
        add_direct_router(&mut ncp, rtr_short, rtr_ieee, 6_500);

        let sed1_short = 0x4501u16;
        let sed1_ieee = 0x0015_8D00_4501_0001u64;
        let sed2_short = 0x4502u16;
        let sed2_ieee = 0x0015_8D00_4502_0002u64;
        add_sleepy_end_device(&mut ncp, sed1_short, sed1_ieee);
        add_sleepy_end_device(&mut ncp, sed2_short, sed2_ieee);

        let now_us = 100_000u64;
        // Hold RCP TX completions so frames stay in-flight mid-burst.
        rcp.set_status_mode(RcpStatusMode::HoldAll);

        // Queue 3 non-ACK unicasts to router + 2 indirect unicasts to SEDs.
        for i in 0..3u8 {
            let tid = ledger.alloc_trans_id(1).unwrap();
            ledger.record_accepted(1, tid, AfRequestKind::NonAckUnicast);
            ncp.feed_znp_bytes(
                &AfDataRequest {
                    dst_addr: rtr_short,
                    dst_endpoint: 1,
                    src_endpoint: 1,
                    cluster_id: CLUSTER_ON_OFF,
                    trans_id: tid,
                    options: 0x00,
                    radius: 10,
                    data: vec![0x01, i, 0x01],
                }
                .to_frame()
                .encode(),
                now_us + u64::from(i) * 25_000,
            );
            ledger.observe_znp_frames(&decode_znp_frames(&ncp.drain_znp_tx()), "pre-reset router");
            rcp.pump_ncp_to_rcp(&mut ncp, now_us + u64::from(i) * 25_000);
        }
        for &(sed_s, tag) in &[(sed1_short, 0xA1u8), (sed2_short, 0xA2u8)] {
            let tid = ledger.alloc_trans_id(1).unwrap();
            ledger.record_accepted(1, tid, AfRequestKind::NonAckUnicast);
            ncp.feed_znp_bytes(
                &AfDataRequest {
                    dst_addr: sed_s,
                    dst_endpoint: 1,
                    src_endpoint: 1,
                    cluster_id: CLUSTER_ON_OFF,
                    trans_id: tid,
                    options: 0x00,
                    radius: 10,
                    data: vec![0x01, tag, 0x01],
                }
                .to_frame()
                .encode(),
                now_us + 80_000,
            );
            ledger.observe_znp_frames(&decode_znp_frames(&ncp.drain_znp_tx()), "pre-reset sed");
            rcp.pump_ncp_to_rcp(&mut ncp, now_us + 80_000);
        }

        // Advance so SEDs have indirect frames queued and MacSrcMatch populated.
        // Observe the immediate Success confirms emitted when SED frames are buffered into
        // indirect_tx_queue BEFORE injecting the mid-burst reset.
        ncp.tick(now_us + 150_000);
        ledger.observe_znp_frames(
            &decode_znp_frames(&ncp.drain_znp_tx()),
            &format!("reset {reset_code} pre-reset sed indirect buffering"),
        );
        rcp.pump_ncp_to_rcp(&mut ncp, now_us + 150_000);
        assert!(
            rcp.src_match_short.contains(&sed1_short) && rcp.src_match_short.contains(&sed2_short),
            "reset {reset_code}: SEDs must be in RCP MacSrcMatchShort before reset"
        );

        // Inject unsolicited MG24 reset mid-burst!
        rcp.inject_unsolicited_reset(&mut ncp, reset_code, now_us + 200_000);

        // Verify all in-flight pending confirms drained with MacChannelAccessFailure.
        let post_reset_znp = decode_znp_frames(&ncp.drain_znp_tx());
        for f in &post_reset_znp {
            if f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
            {
                let cnf = AfDataConfirm::decode(&f.payload).unwrap();
                assert_eq!(
                    cnf.status,
                    ZnpStatus::MacChannelAccessFailure.as_u8(),
                    "reset {reset_code}: mid-burst drained confirm must be MacChannelAccessFailure"
                );
            }
        }
        ledger.observe_znp_frames(&post_reset_znp, &format!("reset {reset_code}"));
        ledger.assert_quiescent(&format!(
            "reset {reset_code} drained all in-flight confirms"
        ));

        // Verify exact ordered recovery sequence on RCP (all TID = 0 already enforced by Virtual RCP!).
        let props: Vec<SpinelProp> = rcp.prop_log.iter().map(|&(_, p)| p).collect();
        let expected_prefix = [
            SpinelProp::PhyChan,
            SpinelProp::Mac154PanId,
            SpinelProp::Mac154Saddr,
            SpinelProp::Mac154Laddr,
            SpinelProp::MaxChildren,
            SpinelProp::MacSrcMatchEnabled,
        ];
        assert!(
            props.starts_with(&expected_prefix),
            "reset {reset_code}: recovery prefix mismatch: got {props:?}"
        );
        let expected_suffix = [
            SpinelProp::PhyTxPower,
            SpinelProp::PhyEnabled,
            SpinelProp::MacRawStreamEnabled,
        ];
        assert!(
            props.ends_with(&expected_suffix),
            "reset {reset_code}: recovery suffix mismatch: got {props:?}"
        );

        // Verify RCP state fully restored including MacSrcMatch entries for both SEDs!
        assert_eq!(rcp.phy_chan, Some(HOME_CHANNEL));
        assert_eq!(rcp.pan_id, Some(TEST_PAN_ID));
        assert_eq!(rcp.saddr, Some(0x0000));
        assert_eq!(rcp.laddr, Some(COORD_IEEE));
        assert!(rcp.src_match_enabled);
        assert!(rcp.phy_enabled);
        assert!(rcp.raw_stream_enabled);
        assert_eq!(rcp.tx_power, Some(8));
        assert!(
            rcp.src_match_short.contains(&sed1_short) && rcp.src_match_short.contains(&sed2_short),
            "reset {reset_code}: MacSrcMatchShortEntries not restored: {:?}",
            rcp.src_match_short
        );
        assert!(
            rcp.src_match_ext.contains(&sed1_ieee) && rcp.src_match_ext.contains(&sed2_ieee),
            "reset {reset_code}: MacSrcMatchExtEntries not restored: {:?}",
            rcp.src_match_ext
        );

        // Post-reset SED poll must still deliver the pending indirect frame!
        rcp.set_status_mode(RcpStatusMode::Fixed {
            status: SPINEL_STATUS_OK,
            use_3byte: true,
        });
        let before_tx = rcp.tx_history.len();
        let poll_psdu = build_mac_data_request_psdu(TEST_PAN_ID, sed1_short, 77);
        let sp = wrap_stream_raw_rx(&poll_psdu, None);
        rcp.deliver_rcp_to_ncp_via_hdlc(&mut ncp, &sp, now_us + 250_000);
        rcp.pump_ncp_to_rcp(&mut ncp, now_us + 250_000);
        assert!(
            rcp.tx_history[before_tx..].iter().any(|t| t
                .aps_tx
                .as_ref()
                .is_some_and(|a| a.nwk_dst == sed1_short)),
            "reset {reset_code}: post-reset SED poll must deliver indirect frame to {sed1_short:#06X}"
        );
    }
}

#[test]
fn virtual_rcp_hdlc_lite_special_byte_escaping_and_fcs_corruption() {
    // Craft a Spinel payload containing every HDLC-Lite special control byte:
    // 0x7E (FLAG), 0x7D (ESCAPE), 0x11 (XON), 0x13 (XOFF), 0xF8 (VENDOR).
    let special_payload = [
        HDLC_FLAG,
        HDLC_ESCAPE,
        HDLC_XON,
        HDLC_XOFF,
        HDLC_VENDOR,
        0x00,
        0xFF,
        HDLC_FLAG,
        HDLC_ESCAPE,
    ];
    let frame = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 7),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &special_payload,
    };
    let mut raw_spinel = [0u8; 64];
    let raw_len = encode_spinel_frame(&frame, &mut raw_spinel).unwrap();
    let raw_slice = &raw_spinel[..raw_len];

    let mut wire = [0u8; 256];
    let wire_len = encode_hdlc(raw_slice, &mut wire).unwrap();
    let wire_slice = &wire[..wire_len];

    // Inside the HDLC payload (excluding leading/trailing 0x7E flags), NO raw special byte may appear.
    assert_eq!(wire_slice[0], HDLC_FLAG);
    assert_eq!(wire_slice[wire_len - 1], HDLC_FLAG);
    for (idx, &b) in wire_slice[1..wire_len - 1].iter().enumerate() {
        assert!(
            !matches!(b, HDLC_FLAG | HDLC_XON | HDLC_XOFF | HDLC_VENDOR),
            "unescaped HDLC special byte {b:#04X} at wire offset {}",
            idx + 1
        );
    }

    // Back-to-back frames sharing a single 0x7E delimiter must both decode bit-exact.
    let mut back_to_back = Vec::new();
    back_to_back.extend_from_slice(wire_slice);
    back_to_back.extend_from_slice(&wire_slice[1..]); // share middle 0x7E flag

    let mut dec = HdlcDecoder::<512>::new();
    let mut decoded = Vec::new();
    for &b in &back_to_back {
        if let Some(res) = dec.push_byte(b) {
            decoded.push(res.expect("valid back-to-back HDLC frame").to_vec());
        }
    }
    assert_eq!(
        decoded.len(),
        2,
        "back-to-back shared-flag HDLC frames must decode 2 frames"
    );
    assert_eq!(decoded[0].as_slice(), raw_slice);
    assert_eq!(decoded[1].as_slice(), raw_slice);

    // Every single-bit flip in the wire body (except flag delimiters) must be rejected by PPP FCS-16.
    for byte_idx in 1..wire_len - 1 {
        let mut corrupted = wire_slice.to_vec();
        corrupted[byte_idx] ^= 0x01;
        // Skip if flipping bit 0 accidentally created a raw 0x7E flag inside the body.
        if corrupted[byte_idx] == HDLC_FLAG {
            corrupted[byte_idx] ^= 0x03;
        }
        let mut cdec = HdlcDecoder::<512>::new();
        let mut got = Vec::new();
        for &b in &corrupted {
            if let Some(Ok(f)) = cdec.push_byte(b) {
                got.push(f.to_vec());
            }
        }
        assert!(
            got.is_empty(),
            "HDLC-Lite FCS-16 must reject corrupted wire byte at index {byte_idx}"
        );
    }
}

// ===========================================================================
// AREA 3: Inter-PAN / Touchlink Off-Channel Hold Race Matrix
// ===========================================================================

fn send_interpan_set(ncp: &mut ZigbeeNcp<InMemoryNvStore>, ch: u8, now_us: u64) {
    ncp.feed_znp_bytes(
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set.as_u8(),
            data: [ch, 0, 0, 0],
            data_len: 1,
        }
        .to_frame()
        .encode(),
        now_us,
    );
    let _ = ncp.drain_znp_tx();
}

fn send_interpan_clr(ncp: &mut ZigbeeNcp<InMemoryNvStore>, now_us: u64) {
    ncp.feed_znp_bytes(
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Clr.as_u8(),
            data: [0; 4],
            data_len: 0,
        }
        .to_frame()
        .encode(),
        now_us,
    );
    let _ = ncp.drain_znp_tx();
}

fn send_interpan_touchlink_tx(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    trans_id: u8,
    now_us: u64,
) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(
        &AfDataRequestExt {
            dst_addr_mode: 0x0F,
            dst_addr: [0xFF, 0xFF, 0, 0, 0, 0, 0, 0],
            dst_endpoint: 0xFE,
            dst_pan_id: 0xFFFF,
            src_endpoint: 12,
            cluster_id: CLUSTER_TOUCHLINK,
            trans_id,
            options: 0x00,
            radius: 1,
            data: vec![0x11, trans_id, 0x00, 0xDE, 0xAD, 0xBE, 0xEF],
        }
        .to_frame()
        .encode(),
        now_us,
    );
    decode_znp_frames(&ncp.drain_znp_tx())
}

fn queue_intra_pan_unicast_and_broadcast(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    dst_short: u16,
    base_tid: u8,
    now_us: u64,
) {
    ncp.feed_znp_bytes(
        &AfDataRequest {
            dst_addr: dst_short,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: base_tid,
            options: 0x00,
            radius: 10,
            data: vec![0x01, base_tid, 0x01],
        }
        .to_frame()
        .encode(),
        now_us,
    );
    let _ = ncp.drain_znp_tx();

    let mut bcast = [0u8; 8];
    bcast[0..2].copy_from_slice(&0xFFFDu16.to_le_bytes());
    ncp.feed_znp_bytes(
        &AfDataRequestExt {
            dst_addr_mode: 0x0F,
            dst_addr: bcast,
            dst_endpoint: 0xFF,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: base_tid.wrapping_add(1),
            options: 0x00,
            radius: 10,
            data: vec![0x01, base_tid.wrapping_add(1), 0x00],
        }
        .to_frame()
        .encode(),
        now_us + 1_000,
    );
    let _ = ncp.drain_znp_tx();
}

#[test]
fn interpan_race_matrix_mgmt_nwk_update_9s_expiry_all_channels() {
    for &ip_ch in &[11u8, 20, 25] {
        let new_home_ch = 26u8; // distinct from HOME_CHANNEL(15) and ip_ch(11/20/25)
        let mut ncp = build_ready_ncp(true, HOME_CHANNEL);
        let mut rcp = VirtualMultiPanRcp::new(1_000);
        let rtr_short = 0x5101u16;
        add_direct_router(&mut ncp, rtr_short, 0x0015_8D00_5101_0001, 6_000);

        let mut now_us = 100_000u64;
        // 1. Schedule Mgmt_NWK_Update 9 s channel switch to channel 26.
        ncp.feed_znp_bytes(
            &build_mgmt_nwk_update_channel_switch(new_home_ch).encode(),
            now_us,
        );
        let _ = ncp.drain_znp_tx();
        rcp.pump_ncp_to_rcp(&mut ncp, now_us);
        now_us += 10_000;
        rcp.service_due(&mut ncp, now_us);
        let _ = ncp.drain_znp_tx();

        // 2. Enter Inter-PAN off-channel hold on ip_ch BEFORE the 9 s timer expires.
        now_us += 1_000_000;
        send_interpan_set(&mut ncp, ip_ch, now_us);
        rcp.pump_ncp_to_rcp(&mut ncp, now_us);
        assert_eq!(
            rcp.phy_chan_history,
            vec![ip_ch],
            "ip_ch={ip_ch}: must emit PhyChan({ip_ch})"
        );

        // 3. Queue intra-PAN unicast & broadcast while held -> ZERO intra-PAN may emit on ip_ch!
        let tx_before_intra = rcp.tx_history.len();
        queue_intra_pan_unicast_and_broadcast(&mut ncp, rtr_short, 0x10, now_us + 10_000);
        ncp.tick(now_us + 50_000);
        rcp.pump_ncp_to_rcp(&mut ncp, now_us + 50_000);
        assert!(
            rcp.tx_history[tx_before_intra..].is_empty(),
            "ip_ch={ip_ch}: ZERO intra-PAN frames may emit while Inter-PAN hold is active"
        );

        // 4. Send Inter-PAN Touchlink frame -> MUST carry exact channel byte `ip_ch`.
        let _ = send_interpan_touchlink_tx(&mut ncp, 0x20, now_us + 60_000);
        rcp.pump_ncp_to_rcp(&mut ncp, now_us + 60_000);
        let ip_tx = rcp.tx_history.last().expect("Inter-PAN TX must emit");
        assert!(ip_tx.is_interpan);
        assert_eq!(
            ip_tx.channel,
            Some(ip_ch),
            "Inter-PAN StreamRaw channel byte must be {ip_ch}"
        );
        rcp.service_due(&mut ncp, now_us + 70_000);
        let _ = ncp.drain_znp_tx();

        // 5. Expire the 9 s Mgmt_NWK_Update timer while STILL in Inter-PAN hold!
        now_us = 100_000 + 9_500_000;
        let tx_before_expiry = rcp.tx_history.len();
        ncp.tick(now_us);
        rcp.pump_ncp_to_rcp(&mut ncp, now_us);
        assert_eq!(
            ncp.host().unwrap().config().channel,
            new_home_ch,
            "ip_ch={ip_ch}: host logical channel must advance to {new_home_ch} on 9 s expiry"
        );
        assert_eq!(
            rcp.phy_chan_history,
            vec![ip_ch],
            "ip_ch={ip_ch}: PhyChan({new_home_ch}) must NOT preempt active Inter-PAN hold"
        );
        assert!(
            rcp.tx_history[tx_before_expiry..].is_empty(),
            "ip_ch={ip_ch}: zero intra-PAN frames may leak when 9 s switch expires during Inter-PAN hold"
        );

        // 6. Release Inter-PAN hold via Clr -> MUST emit PhyChan(new_home_ch), NOT old HOME_CHANNEL!
        now_us += 50_000;
        send_interpan_clr(&mut ncp, now_us);
        rcp.pump_ncp_to_rcp(&mut ncp, now_us);
        assert_eq!(
            rcp.phy_chan_history,
            vec![ip_ch, new_home_ch],
            "ip_ch={ip_ch}: InterPan Clr must restore NEW home channel {new_home_ch}"
        );

        // 7. Tick -> suspended intra-PAN unicast & broadcast MUST resume on `new_home_ch`.
        let tx_before_resume = rcp.tx_history.len();
        for _ in 0..4 {
            now_us += 30_000;
            ncp.tick(now_us);
            rcp.pump_ncp_to_rcp(&mut ncp, now_us);
            rcp.service_due(&mut ncp, now_us + 5_000);
            let _ = ncp.drain_znp_tx();
        }
        let resumed = &rcp.tx_history[tx_before_resume..];
        assert!(
            resumed.len() >= 2,
            "ip_ch={ip_ch}: suspended intra-PAN unicast+broadcast must resume after Clr, got {}",
            resumed.len()
        );
        for tx in resumed {
            assert!(!tx.is_interpan);
            assert_eq!(
                tx.channel,
                Some(new_home_ch),
                "ip_ch={ip_ch}: resumed intra-PAN TX must carry new channel {new_home_ch}"
            );
        }
    }
}

#[test]
fn interpan_race_matrix_mg24_reset_112_to_120_all_channels() {
    for &ip_ch in &[11u8, 20, 25] {
        for reset_code in SPINEL_STATUS_RESET_MIN..=SPINEL_STATUS_RESET_MAX {
            let mut ncp = build_ready_ncp(true, HOME_CHANNEL);
            let mut rcp = VirtualMultiPanRcp::new(1_000);
            let rtr_short = 0x5201u16;
            add_direct_router(&mut ncp, rtr_short, 0x0015_8D00_5201_0001, 6_000);

            let mut now_us = 100_000u64;
            send_interpan_set(&mut ncp, ip_ch, now_us);
            rcp.pump_ncp_to_rcp(&mut ncp, now_us);
            assert_eq!(rcp.phy_chan_history, vec![ip_ch]);

            // Queue intra-PAN unicast + broadcast -> must NOT emit on ip_ch.
            let tx_before_intra = rcp.tx_history.len();
            queue_intra_pan_unicast_and_broadcast(&mut ncp, rtr_short, 0x30, now_us + 5_000);
            ncp.tick(now_us + 20_000);
            rcp.pump_ncp_to_rcp(&mut ncp, now_us + 20_000);
            assert!(
                rcp.tx_history[tx_before_intra..].is_empty(),
                "ip_ch={ip_ch} reset={reset_code}: zero intra-PAN allowed on foreign channel"
            );

            // Hold RCP TX so an Inter-PAN frame is in-flight when MG24 resets.
            rcp.set_status_mode(RcpStatusMode::HoldAll);
            let _ = send_interpan_touchlink_tx(&mut ncp, 0x40, now_us + 30_000);
            rcp.pump_ncp_to_rcp(&mut ncp, now_us + 30_000);
            assert_eq!(rcp.tx_history.last().unwrap().channel, Some(ip_ch));

            // Inject MG24 reset -> must clear Inter-PAN hold and emit PhyChan(HOME_CHANNEL).
            now_us += 50_000;
            rcp.inject_unsolicited_reset(&mut ncp, reset_code, now_us);
            assert_eq!(
                rcp.phy_chan_history,
                vec![ip_ch, HOME_CHANNEL],
                "ip_ch={ip_ch} reset={reset_code}: PhyChan sequence must be [{ip_ch}, {HOME_CHANNEL}]"
            );
            let post_reset = decode_znp_frames(&ncp.drain_znp_tx());
            assert!(
                post_reset.iter().any(|f| f.cmd_type == MtCmdType::Areq
                    && f.subsys == MtSubsys::Af
                    && f.cmd1 == af_cmd::DATA_CONFIRM
                    && AfDataConfirm::decode(&f.payload).unwrap()
                        == AfDataConfirm {
                            status: ZnpStatus::MacChannelAccessFailure.as_u8(),
                            endpoint: 12,
                            trans_id: 0x40,
                        }),
                "ip_ch={ip_ch} reset={reset_code}: in-flight Inter-PAN confirm must drain with MacChannelAccessFailure"
            );

            // Re-enable normal RCP servicing and verify suspended intra-PAN queues resume on HOME_CHANNEL.
            rcp.set_status_mode(RcpStatusMode::Fixed {
                status: SPINEL_STATUS_OK,
                use_3byte: true,
            });
            let tx_before_resume = rcp.tx_history.len();
            for _ in 0..4 {
                now_us += 30_000;
                ncp.tick(now_us);
                rcp.pump_ncp_to_rcp(&mut ncp, now_us);
                rcp.service_due(&mut ncp, now_us + 5_000);
                let _ = ncp.drain_znp_tx();
            }
            let resumed = &rcp.tx_history[tx_before_resume..];
            assert!(
                resumed.len() >= 2,
                "ip_ch={ip_ch} reset={reset_code}: suspended intra-PAN queues must resume"
            );
            for tx in resumed {
                assert!(!tx.is_interpan);
                assert_eq!(tx.channel, Some(HOME_CHANNEL));
            }
        }
    }
}

#[test]
fn interpan_race_matrix_host_disconnect_all_channels() {
    for &ip_ch in &[11u8, 20, 25] {
        let mut ncp = build_ready_ncp(true, HOME_CHANNEL);
        let mut rcp = VirtualMultiPanRcp::new(1_000);
        let rtr_short = 0x5301u16;
        add_direct_router(&mut ncp, rtr_short, 0x0015_8D00_5301_0001, 6_000);

        let mut now_us = 100_000u64;
        send_interpan_set(&mut ncp, ip_ch, now_us);
        rcp.pump_ncp_to_rcp(&mut ncp, now_us);
        assert_eq!(rcp.phy_chan_history, vec![ip_ch]);

        let tx_before_intra = rcp.tx_history.len();
        queue_intra_pan_unicast_and_broadcast(&mut ncp, rtr_short, 0x50, now_us + 5_000);
        ncp.tick(now_us + 20_000);
        rcp.pump_ncp_to_rcp(&mut ncp, now_us + 20_000);
        assert!(rcp.tx_history[tx_before_intra..].is_empty());

        rcp.set_status_mode(RcpStatusMode::HoldAll);
        let _ = send_interpan_touchlink_tx(&mut ncp, 0x55, now_us + 25_000);
        rcp.pump_ncp_to_rcp(&mut ncp, now_us + 25_000);
        assert_eq!(rcp.tx_history.last().unwrap().channel, Some(ip_ch));

        // Host disconnects mid-Inter-PAN hold -> immediate PhyChan(HOME_CHANNEL) restoration!
        now_us += 30_000;
        ncp.on_host_disconnect();
        rcp.pump_ncp_to_rcp(&mut ncp, now_us);
        assert_eq!(
            rcp.phy_chan_history,
            vec![ip_ch, HOME_CHANNEL],
            "ip_ch={ip_ch}: on_host_disconnect must restore PhyChan({HOME_CHANNEL})"
        );

        // Complete the pre-disconnect Inter-PAN TX -> must NOT emit a ghost AF_DATA_CONFIRM!
        rcp.complete_one_with_status(&mut ncp, SPINEL_STATUS_OK, true, now_us + 5_000);
        let after_dc_znp = decode_znp_frames(&ncp.drain_znp_tx());
        assert!(
            !after_dc_znp.iter().any(|f| f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM),
            "ip_ch={ip_ch}: zero ghost AF_DATA_CONFIRM allowed after on_host_disconnect"
        );

        // Suspended intra-PAN queues must resume on HOME_CHANNEL!
        rcp.set_status_mode(RcpStatusMode::Fixed {
            status: SPINEL_STATUS_OK,
            use_3byte: true,
        });
        let tx_before_resume = rcp.tx_history.len();
        for _ in 0..4 {
            now_us += 30_000;
            ncp.tick(now_us);
            rcp.pump_ncp_to_rcp(&mut ncp, now_us);
            rcp.service_due(&mut ncp, now_us + 5_000);
            let _ = ncp.drain_znp_tx();
        }
        let resumed = &rcp.tx_history[tx_before_resume..];
        assert!(
            resumed.len() >= 2,
            "ip_ch={ip_ch}: intra-PAN queues must resume after disconnect"
        );
        for tx in resumed {
            assert!(!tx.is_interpan);
            assert_eq!(tx.channel, Some(HOME_CHANNEL));
        }
    }
}

#[test]
fn interpan_race_matrix_clr_and_foreign_no_ack_preserves_own_pan_source_routes() {
    for &ip_ch in &[11u8, 20, 25] {
        let mut ncp = build_ready_ncp(true, HOME_CHANNEL);
        let mut rcp = VirtualMultiPanRcp::new(1_000);

        let dst_short = 0x5401u16;
        let relay1 = 0x6401u16;
        let relay2 = 0x6402u16;
        add_direct_router(&mut ncp, dst_short, 0x0015_8D00_5401_0001, 6_000);
        add_direct_router(&mut ncp, relay1, 0x0015_8D00_6401_0001, 6_100);
        add_direct_router(&mut ncp, relay2, 0x0015_8D00_6402_0001, 6_200);
        ncp.host_mut()
            .unwrap()
            .seed_source_route(dst_short, &[relay1, relay2], 7_000);
        assert_eq!(
            ncp.host().unwrap().source_routes().get_relays(dst_short),
            Some(&[relay1, relay2][..])
        );

        let mut now_us = 100_000u64;
        send_interpan_set(&mut ncp, ip_ch, now_us);
        rcp.pump_ncp_to_rcp(&mut ncp, now_us);
        assert_eq!(rcp.phy_chan_history, vec![ip_ch]);

        // Queue intra-PAN unicast + broadcast (zero emitted on ip_ch).
        let tx_before_intra = rcp.tx_history.len();
        queue_intra_pan_unicast_and_broadcast(&mut ncp, dst_short, 0x60, now_us + 5_000);
        ncp.tick(now_us + 20_000);
        rcp.pump_ncp_to_rcp(&mut ncp, now_us + 20_000);
        assert!(rcp.tx_history[tx_before_intra..].is_empty());

        // Send Inter-PAN TX and fail it with SPINEL_STATUS_NO_ACK (17).
        rcp.set_status_mode(RcpStatusMode::Fixed {
            status: SPINEL_STATUS_NO_ACK,
            use_3byte: true,
        });
        let _ = send_interpan_touchlink_tx(&mut ncp, 0x65, now_us + 25_000);
        rcp.pump_ncp_to_rcp(&mut ncp, now_us + 25_000);
        assert_eq!(rcp.tx_history.last().unwrap().channel, Some(ip_ch));

        now_us += 30_000;
        rcp.service_due(&mut ncp, now_us);
        let znp_rsps = decode_znp_frames(&ncp.drain_znp_tx());
        assert!(
            znp_rsps.iter().any(|f| f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
                && AfDataConfirm::decode(&f.payload).unwrap()
                    == AfDataConfirm {
                        status: ZnpStatus::MacNoAck.as_u8(),
                        endpoint: 12,
                        trans_id: 0x65,
                    }),
            "ip_ch={ip_ch}: Inter-PAN NO_ACK must report MacNoAck"
        );

        // Own-PAN source_routes MUST be 100% untouched by foreign-PAN NO_ACK!
        assert_eq!(
            ncp.host().unwrap().source_routes().get_relays(dst_short),
            Some(&[relay1, relay2][..]),
            "ip_ch={ip_ch}: foreign-PAN NO_ACK must NEVER invalidate own-PAN source_routes"
        );

        // Clear Inter-PAN hold -> PhyChan(HOME_CHANNEL) and suspended intra-PAN resumes with
        // intact source route!
        rcp.set_status_mode(RcpStatusMode::Fixed {
            status: SPINEL_STATUS_OK,
            use_3byte: true,
        });
        now_us += 10_000;
        send_interpan_clr(&mut ncp, now_us);
        rcp.pump_ncp_to_rcp(&mut ncp, now_us);
        assert_eq!(rcp.phy_chan_history, vec![ip_ch, HOME_CHANNEL]);

        let tx_before_resume = rcp.tx_history.len();
        for _ in 0..4 {
            now_us += 30_000;
            ncp.tick(now_us);
            rcp.pump_ncp_to_rcp(&mut ncp, now_us);
            rcp.service_due(&mut ncp, now_us + 5_000);
            let _ = ncp.drain_znp_tx();
        }
        let resumed = &rcp.tx_history[tx_before_resume..];
        assert!(resumed.len() >= 2);
        assert!(
            resumed.iter().any(
                |tx| tx.aps_tx.as_ref().is_some_and(|a| a.nwk_dst == dst_short
                    && a.has_source_route
                    && a.mac_dst == relay2)
            ),
            "ip_ch={ip_ch}: resumed unicast must still use intact own-PAN source route"
        );
        for tx in resumed {
            assert!(!tx.is_interpan);
            assert_eq!(tx.channel, Some(HOME_CHANNEL));
        }
    }
}

#[test]
fn interpan_race_matrix_15_of_15_tid_saturation_all_channels_and_recoveries() {
    #[derive(Clone, Copy, Debug)]
    enum RecoveryPath {
        InterPanClr,
        HostDisconnect,
        Mg24Reset,
    }

    for &ip_ch in &[11u8, 20, 25] {
        for &recovery in &[
            RecoveryPath::InterPanClr,
            RecoveryPath::HostDisconnect,
            RecoveryPath::Mg24Reset,
        ] {
            let mut ncp = build_ready_ncp(true, HOME_CHANNEL);
            let mut rcp = VirtualMultiPanRcp::new(1_000);
            let rtr_short = 0x5501u16;
            add_direct_router(&mut ncp, rtr_short, 0x0015_8D00_5501_0001, 6_000);

            let mut now_us = 100_000u64;
            rcp.set_status_mode(RcpStatusMode::HoldAll);

            // Saturate all 15/15 Spinel TIDs (1..=15) using Inter-PAN frames before entering
            // the off-channel hold (or mix of intra-PAN + Inter-PAN). Specifically:
            // send 13 intra-PAN unicasts (hitting the StormShaper <=13 pause threshold) +
            // 2 Inter-PAN frames on HOME_CHANNEL to occupy all 15/15 TIDs without evicting any!
            for i in 0..13u8 {
                now_us += 25_000;
                ncp.feed_znp_bytes(
                    &AfDataRequest {
                        dst_addr: rtr_short,
                        dst_endpoint: 1,
                        src_endpoint: 1,
                        cluster_id: CLUSTER_ON_OFF,
                        trans_id: 1 + i,
                        options: 0x00,
                        radius: 10,
                        data: vec![0x01, i, 0x01],
                    }
                    .to_frame()
                    .encode(),
                    now_us,
                );
                let _ = ncp.drain_znp_tx();
                rcp.pump_ncp_to_rcp(&mut ncp, now_us);
            }
            for i in 0..2u8 {
                now_us += 5_000;
                let _ = send_interpan_touchlink_tx(&mut ncp, 0x80 + i, now_us);
                rcp.pump_ncp_to_rcp(&mut ncp, now_us);
            }
            assert_eq!(
                rcp.active_tids.len(),
                15,
                "ip_ch={ip_ch} {recovery:?}: must have exactly 15/15 active TIDs"
            );

            // Enter Inter-PAN off-channel hold on ip_ch (control frame uses TID = 0 -> succeeds!).
            now_us += 5_000;
            send_interpan_set(&mut ncp, ip_ch, now_us);
            rcp.pump_ncp_to_rcp(&mut ncp, now_us);
            assert_eq!(rcp.phy_chan_history, vec![ip_ch]);

            // Attempt Inter-PAN TX at 15/15 TIDs -> MUST fail fast with BufferFull, 0 TX emitted!
            let tx_before_full = rcp.tx_history.len();
            let full_rsps = send_interpan_touchlink_tx(&mut ncp, 0x90, now_us + 1_000);
            assert!(
                full_rsps.iter().any(|f| f.cmd_type == MtCmdType::Areq
                    && f.subsys == MtSubsys::Af
                    && f.cmd1 == af_cmd::DATA_CONFIRM
                    && AfDataConfirm::decode(&f.payload).unwrap()
                        == AfDataConfirm {
                            status: ZnpStatus::BufferFull.as_u8(),
                            endpoint: 12,
                            trans_id: 0x90,
                        }),
                "ip_ch={ip_ch} {recovery:?}: Inter-PAN TX at 15/15 TIDs must fail fast with BufferFull"
            );
            rcp.pump_ncp_to_rcp(&mut ncp, now_us + 1_000);
            assert_eq!(
                rcp.tx_history.len(),
                tx_before_full,
                "ip_ch={ip_ch} {recovery:?}: zero Spinel TX allowed at 15/15 TIDs"
            );
            assert_eq!(rcp.active_tids.len(), 15);

            // Queue intra-PAN unicast + broadcast while held & saturated -> zero emitted on ip_ch.
            queue_intra_pan_unicast_and_broadcast(&mut ncp, rtr_short, 0xA0, now_us + 2_000);
            ncp.tick(now_us + 5_000);
            rcp.pump_ncp_to_rcp(&mut ncp, now_us + 5_000);
            assert_eq!(rcp.tx_history.len(), tx_before_full);

            // Free 1 TID -> retry Inter-PAN TX -> MUST succeed on `ip_ch` with the freed TID!
            let freed = rcp
                .complete_one_with_status(&mut ncp, SPINEL_STATUS_OK, true, now_us + 6_000)
                .expect("complete 1 held TID");
            let _ = ncp.drain_znp_tx();
            let retry_rsps = send_interpan_touchlink_tx(&mut ncp, 0x91, now_us + 7_000);
            assert!(
                !retry_rsps.iter().any(|f| f.cmd_type == MtCmdType::Areq
                    && f.subsys == MtSubsys::Af
                    && f.cmd1 == af_cmd::DATA_CONFIRM
                    && AfDataConfirm::decode(&f.payload).unwrap().status
                        == ZnpStatus::BufferFull.as_u8()),
                "ip_ch={ip_ch} {recovery:?}: Inter-PAN TX after freeing 1 TID must succeed"
            );
            rcp.pump_ncp_to_rcp(&mut ncp, now_us + 7_000);
            let ip_tx = rcp.tx_history.last().unwrap();
            assert!(ip_tx.is_interpan);
            assert_eq!(ip_tx.channel, Some(ip_ch));
            assert_eq!(
                ip_tx.tid, freed.tid,
                "must reuse the exact freed TID {}",
                freed.tid
            );

            // Execute recovery path and drain held TIDs so suspended intra-PAN queues can resume.
            now_us += 10_000;
            match recovery {
                RecoveryPath::InterPanClr => {
                    send_interpan_clr(&mut ncp, now_us);
                    rcp.pump_ncp_to_rcp(&mut ncp, now_us);
                    while rcp
                        .complete_one_with_status(&mut ncp, SPINEL_STATUS_OK, true, now_us)
                        .is_some()
                    {
                        let _ = ncp.drain_znp_tx();
                    }
                }
                RecoveryPath::HostDisconnect => {
                    ncp.on_host_disconnect();
                    rcp.pump_ncp_to_rcp(&mut ncp, now_us);
                    while rcp
                        .complete_one_with_status(&mut ncp, SPINEL_STATUS_OK, true, now_us)
                        .is_some()
                    {
                        let _ = ncp.drain_znp_tx();
                    }
                }
                RecoveryPath::Mg24Reset => {
                    rcp.inject_unsolicited_reset(&mut ncp, SPINEL_STATUS_RESET_MIN + 2, now_us);
                    let _ = ncp.drain_znp_tx();
                }
            }

            assert_eq!(
                rcp.phy_chan_history,
                vec![ip_ch, HOME_CHANNEL],
                "ip_ch={ip_ch} {recovery:?}: exact PhyChan sequence must be [{ip_ch}, {HOME_CHANNEL}]"
            );

            // Suspended intra-PAN queues must now resume cleanly on HOME_CHANNEL!
            rcp.set_status_mode(RcpStatusMode::Fixed {
                status: SPINEL_STATUS_OK,
                use_3byte: true,
            });
            let tx_before_resume = rcp.tx_history.len();
            for _ in 0..4 {
                now_us += 30_000;
                ncp.tick(now_us);
                rcp.pump_ncp_to_rcp(&mut ncp, now_us);
                rcp.service_due(&mut ncp, now_us + 5_000);
                let _ = ncp.drain_znp_tx();
            }
            let resumed = &rcp.tx_history[tx_before_resume..];
            assert!(
                resumed.len() >= 2,
                "ip_ch={ip_ch} {recovery:?}: suspended intra-PAN queues must resume after recovery"
            );
            for tx in resumed {
                assert!(!tx.is_interpan);
                assert_eq!(tx.channel, Some(HOME_CHANNEL));
            }
        }
    }
}
