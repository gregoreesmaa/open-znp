//! Hard Spec Compliance Suite 1: Mesh, Asymmetric Routing, BTT, 500-Step SED/SrcMatch Fuzzer,
//! Short-Address Conflict Resolution & Multi-Layer Wraparound.
//!
//! Specification coverage:
//! 1. **Multi-Hop Passive-ACK Broadcast Propagation & 9 s BTT Saturation** (`05-3474-23` §3.6.6)
//! 2. **Asymmetric-Link Diamond Routing, MTORR, Failover & Competing Route-Reply Cost Races**
//!    (`05-3474-23` §3.6.3–§3.6.4)
//! 3. **500-Step Seeded SED Aging, Roaming & `SrcMatchMirror` Invariant Fuzzer**
//!    (`05-3474-23` §3.6.10–§3.6.11, IEEE 802.15.4 §6.7.3)
//! 4. **Short-Address Conflict Resolution & `rejoin_poll_alias` Handoff**
//!    (`05-3474-23` §3.6.1.10.5, §3.4.3)
//! 5. **Concurrent Unsecured Rejoin DoS vs Router `Update-Device(TrustCenterRejoin)` Isolation
//!    & Multi-Layer Wraparound / Clock Regression** (`05-3474-23` §4.3.1.1, §4.7.3)

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};
use ieee802154_core::crc::ieee802154_fcs;
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_zcl_report_attributes, AttributeReport, ZclValue, ZDO_DEVICE_ANNCE,
};
use zigbee_host::nwk::{
    NWK_BROADCAST_ALL, NWK_BROADCAST_ROUTERS, NWK_BROADCAST_RX_ON_IDLE, NWK_CMD_ROUTE_RECORD,
    NWK_PASSIVE_ACK_TIMEOUT_US,
};
use zigbee_host::storm_shaper::{BTT_WINDOW_US, GENERAL_BCAST_MAX_ACTIVE};
use zigbee_host::{
    build_end_device_timeout_req_cmd, build_link_status_cmd, build_network_status_cmd,
    build_rejoin_request_cmd, build_route_reply_cmd, build_route_request_cmd, build_zigbee_nonce,
    decrypt_nwk_frame, encrypt_nwk_frame, parse_leave_cmd, parse_rejoin_response_cmd,
    parse_route_reply_cmd, parse_route_request_cmd, ApsDeliveryMode, ApsDupTable, ApsHeader,
    DeviceAnnce, EndDeviceTimeoutReqCmd, HostError, HostEvent, LinkStatusEntry, NetworkStatusCmd,
    NwkAuxSecHeader, NwkDiscoverRoute, NwkError, NwkFrameControl, NwkHeader, RejoinRequestCmd,
    RouteReplyCmd, RouteRequestCmd, SourceRouteSubframe, UpdateDeviceCommand, UpdateDeviceStatus,
    ZigbeeHost, ZigbeeHostConfig, ZigbeeKeyType, CLUSTER_ON_OFF, MAC_ASSOC_STATUS_SUCCESS,
    MAC_CMD_DATA_REQUEST, MAC_TRANSACTION_PERSISTENCE_TIME_US, NWK_CMD_END_DEVICE_TIMEOUT_RSP,
    NWK_CMD_LEAVE, NWK_CMD_NETWORK_STATUS, NWK_CMD_REJOIN_RESPONSE, NWK_CMD_ROUTE_REPLY,
    NWK_CMD_ROUTE_REQUEST, NWK_STATUS_ADDRESS_CONFLICT, NWK_STATUS_LINK_FAILURE,
    NWK_STATUS_SOURCE_ROUTE_FAILURE, PROFILE_HA,
};

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

const SOURCE_ROUTE_MAX_AGE_US: u64 = 1_800_000_000;
const ROUTE_FAILOVER_MTORR_COOLDOWN_US: u64 = 30_000_000;
const ADDR_CONFLICT_COOLDOWN_US: u64 = 30_000_000;
const AGED_OUT_LEAVE_COOLDOWN_US: u64 = 30_000_000;

// ============================================================================
// Reusable Deterministic Harnesses: SrcMatchMirror & VirtualMesh
// ============================================================================

/// Shadow oracle intercepting every `MacSrcMatch{Short,Ext}Entries` Spinel frame
/// emitted by `ZigbeeHost` and verifying exact synchronization with `indirect_tx_queue`.
#[derive(Clone, Debug, Default)]
struct SrcMatchMirror {
    short_entries: BTreeSet<u16>,
    ext_entries: BTreeSet<u64>,
    short_inserts: usize,
    short_removes: usize,
    ext_inserts: usize,
    ext_removes: usize,
}

impl SrcMatchMirror {
    fn observe_frame(&mut self, raw_spinel: &[u8]) {
        let Ok(sp) = decode_spinel_frame(raw_spinel) else {
            return;
        };
        if sp.header.iid != Iid::Zigbee {
            return;
        }
        match sp.prop {
            Some(SpinelProp::MacSrcMatchShortEntries) => match sp.cmd {
                SpinelCmd::PropValueInsert => {
                    assert_eq!(
                        sp.payload.len(),
                        2,
                        "MacSrcMatchShortEntries INSERT must be 2 bytes LE"
                    );
                    let addr = u16::from_le_bytes([sp.payload[0], sp.payload[1]]);
                    self.short_entries.insert(addr);
                    self.short_inserts += 1;
                }
                SpinelCmd::PropValueRemove => {
                    assert_eq!(
                        sp.payload.len(),
                        2,
                        "MacSrcMatchShortEntries REMOVE must be 2 bytes LE"
                    );
                    let addr = u16::from_le_bytes([sp.payload[0], sp.payload[1]]);
                    self.short_entries.remove(&addr);
                    self.short_removes += 1;
                }
                SpinelCmd::PropValueSet if sp.payload.is_empty() => {
                    self.short_entries.clear();
                }
                _ => {}
            },
            Some(SpinelProp::MacSrcMatchExtEntries) => match sp.cmd {
                SpinelCmd::PropValueInsert => {
                    assert_eq!(
                        sp.payload.len(),
                        8,
                        "MacSrcMatchExtEntries INSERT must be 8 bytes BE"
                    );
                    let ieee = u64::from_be_bytes(sp.payload.try_into().unwrap());
                    self.ext_entries.insert(ieee);
                    self.ext_inserts += 1;
                }
                SpinelCmd::PropValueRemove => {
                    assert_eq!(
                        sp.payload.len(),
                        8,
                        "MacSrcMatchExtEntries REMOVE must be 8 bytes BE"
                    );
                    let ieee = u64::from_be_bytes(sp.payload.try_into().unwrap());
                    self.ext_entries.remove(&ieee);
                    self.ext_removes += 1;
                }
                SpinelCmd::PropValueSet if sp.payload.is_empty() => {
                    self.ext_entries.clear();
                }
                _ => {}
            },
            _ => {}
        }
    }

    fn observe_batch(&mut self, frames: &[Vec<u8>]) {
        for frame in frames {
            self.observe_frame(frame);
        }
    }

    fn has_short(&self, short_addr: u16) -> bool {
        self.short_entries.contains(&short_addr)
    }

    fn has_ext(&self, ieee: u64) -> bool {
        self.ext_entries.contains(&ieee)
    }

    /// Assert `src_match_has(addr) == host_has_pending_indirect_for(addr)` for all tracked devices
    /// and assert no orphaned short or ext entries exist in the mirror.
    fn assert_strict_invariant(
        &self,
        host: &ZigbeeHost,
        tracked_devices: &[(u16, u64)],
        context: &str,
    ) {
        let mut expected_ext = BTreeSet::new();
        let mut expected_short = BTreeSet::new();
        for &(_hint_short, ieee) in tracked_devices {
            let pending = host.indirect_tx_len(ieee) > 0;
            if pending {
                expected_ext.insert(ieee);
            }
            assert_eq!(
                self.has_ext(ieee),
                pending,
                "[{context}] SrcMatchMirror EXT mismatch for ieee={ieee:#018x}: mirror={}, pending={pending}",
                self.has_ext(ieee),
            );
            if let Some(bound_short) = host.ieee_to_short(ieee) {
                if pending {
                    expected_short.insert(bound_short);
                }
                assert_eq!(
                    self.has_short(bound_short),
                    pending,
                    "[{context}] SrcMatchMirror SHORT mismatch for short={bound_short:#06x} (ieee={ieee:#018x}): mirror={}, pending={pending}",
                    self.has_short(bound_short),
                );
            }
        }
        assert_eq!(
            self.ext_entries, expected_ext,
            "[{context}] SrcMatchMirror has leaked/missing EXT entries"
        );
        assert_eq!(
            self.short_entries, expected_short,
            "[{context}] SrcMatchMirror has leaked/missing SHORT entries"
        );
    }
}

/// Decoded outgoing IEEE 802.15.4 + NWK frame emitted by `ZigbeeHost`.
#[derive(Clone, Debug)]
struct DecodedTxNwk {
    mac_dst: Addr,
    mac_seq: u8,
    frame_pending: bool,
    nwk_hdr: NwkHeader,
    nwk_fc: u32,
    nwk_payload: Vec<u8>,
}

/// Deterministic virtual node state (router or SED) inside [`VirtualMesh`].
#[derive(Clone, Debug)]
struct VirtualNode {
    short: u16,
    ieee: u64,
    nwk_fc: u32,
    mac_seq: u8,
    nwk_seq: u8,
    aps_counter: u8,
}

impl VirtualNode {
    fn new(short: u16, ieee: u64) -> Self {
        Self {
            short,
            ieee,
            nwk_fc: 1,
            mac_seq: 1,
            nwk_seq: 1,
            aps_counter: 1,
        }
    }

    fn next_fc(&mut self) -> u32 {
        let fc = self.nwk_fc;
        self.nwk_fc = self.nwk_fc.wrapping_add(1);
        fc
    }

    fn next_mac_seq(&mut self) -> u8 {
        let s = self.mac_seq;
        self.mac_seq = self.mac_seq.wrapping_add(1);
        s
    }

    fn next_nwk_seq(&mut self) -> u8 {
        let s = self.nwk_seq;
        self.nwk_seq = self.nwk_seq.wrapping_add(1);
        s
    }

    fn next_aps_counter(&mut self) -> u8 {
        let c = self.aps_counter;
        self.aps_counter = self.aps_counter.wrapping_add(1);
        c
    }
}

/// Deterministic simulated Zigbee PRO mesh harness around `ZigbeeHost` + `SrcMatchMirror`.
struct VirtualMesh {
    host: ZigbeeHost,
    src_match: SrcMatchMirror,
    now_us: u64,
    nodes: BTreeMap<u16, VirtualNode>,
}

impl VirtualMesh {
    fn new(max_children: u8, passive_ack_retries: u8) -> Self {
        let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
        cfg.max_end_device_children = max_children;
        cfg.passive_ack_retries = passive_ack_retries;
        Self {
            host: ZigbeeHost::new(cfg),
            src_match: SrcMatchMirror::default(),
            now_us: 1_000_000,
            nodes: BTreeMap::new(),
        }
    }

    fn tick(&mut self) -> Vec<Vec<u8>> {
        let out = self.host.tick(self.now_us);
        self.src_match.observe_batch(&out);
        out
    }

    fn tick_to(&mut self, ts_us: u64) -> Vec<Vec<u8>> {
        self.now_us = ts_us;
        self.tick()
    }

    fn advance_and_tick(&mut self, delta_us: u64) -> Vec<Vec<u8>> {
        self.now_us = self.now_us.saturating_add(delta_us);
        self.tick()
    }

    fn rx(&mut self, spinel_frame: &[u8]) -> Result<HostEvent, HostError> {
        self.host.handle_spinel_rx(spinel_frame, self.now_us)
    }

    fn rx_and_tick(&mut self, spinel_frame: &[u8]) -> (HostEvent, Vec<Vec<u8>>) {
        let ev = self.rx(spinel_frame).expect("handle_spinel_rx succeeds");
        let tx = self.tick();
        (ev, tx)
    }

    fn add_virtual_node(&mut self, short: u16, ieee: u64) {
        self.nodes.insert(short, VirtualNode::new(short, ieee));
    }

    fn register_router(
        &mut self,
        short: u16,
        ieee: u64,
        incoming_cost_for_coord: u8,
        outgoing_cost_for_coord: u8,
    ) {
        self.host.import_backup_device(short, ieee, None);
        self.add_virtual_node(short, ieee);
        self.send_link_status(
            short,
            &[LinkStatusEntry {
                neighbor_addr: COORD_SHORT,
                incoming_cost: incoming_cost_for_coord,
                outgoing_cost: outgoing_cost_for_coord,
            }],
        );
    }

    fn send_link_status(&mut self, router_short: u16, entries: &[LinkStatusEntry]) {
        let node = self.nodes.get_mut(&router_short).expect("router exists");
        let fc = node.next_fc();
        let seq = node.next_nwk_seq();
        let mac_seq = node.next_mac_seq();
        let ieee = node.ieee;
        let payload = build_link_status_cmd(entries, true, true);
        let mut fcf = NwkFrameControl::command_secured();
        fcf.discover_route = NwkDiscoverRoute::Suppress;
        let hdr = NwkHeader {
            frame_ctrl: fcf,
            dst_addr: NWK_BROADCAST_ROUTERS,
            src_addr: router_short,
            radius: 1,
            seq_num: seq,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(fc, ieee, 0);
        let enc = encrypt_nwk_frame(&hdr, &aux, &payload, &TEST_NWK_KEY).expect("LS encrypts");
        let frame = wrap_mac_data_spinel(0xFFFF, router_short, false, mac_seq, &enc);
        let (ev, _) = self.rx_and_tick(&frame);
        assert_eq!(
            ev,
            HostEvent::NwkCommand {
                src_addr: router_short,
                cmd_id: zigbee_host::nwk::NWK_CMD_LINK_STATUS,
            }
        );
    }

    fn join_direct_sed(&mut self, short: u16, ieee: u64) {
        self.host.import_backup_device(short, ieee, None);
        let node = self
            .nodes
            .entry(short)
            .or_insert_with(|| VirtualNode::new(short, ieee));
        node.short = short;
        node.ieee = ieee;
        let fc = node.next_fc();
        let seq = node.next_nwk_seq();
        let mac_seq = node.next_mac_seq();

        let req = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x00 });
        let mut fcf = NwkFrameControl::command_secured();
        fcf.src_ieee = true;
        let hdr = NwkHeader {
            frame_ctrl: fcf,
            dst_addr: COORD_SHORT,
            src_addr: short,
            radius: 1,
            seq_num: seq,
            dst_ieee: None,
            src_ieee: Some(ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(fc, ieee, 0);
        let enc = encrypt_nwk_frame(&hdr, &aux, &req, &TEST_NWK_KEY).expect("rejoin encrypts");
        let frame = wrap_mac_data_spinel(COORD_SHORT, short, true, mac_seq, &enc);
        let (ev, _) = self.rx_and_tick(&frame);
        assert_eq!(
            ev,
            HostEvent::RejoinResponded {
                device_ieee: ieee,
                assigned_short: short,
                status: MAC_ASSOC_STATUS_SUCCESS,
                secured: true,
            }
        );
        // Poll out the Rejoin Response so the SED starts clean with 0 pending frames.
        self.now_us += 10_000;
        let (poll_ev, _) = self.poll_short(short);
        assert_eq!(
            poll_ev,
            HostEvent::IndirectPoll {
                device_ieee: ieee,
                frame_sent: true,
            }
        );
        assert_eq!(self.host.indirect_tx_len(ieee), 0);
    }

    fn poll_short(&mut self, short_addr: u16) -> (HostEvent, Vec<Vec<u8>>) {
        let mac_seq = self
            .nodes
            .get_mut(&short_addr)
            .map_or(1, VirtualNode::next_mac_seq);
        let poll = build_mac_data_request_spinel(short_addr, mac_seq);
        self.rx_and_tick(&poll)
    }

    fn send_route_record(&mut self, src_short: u16, mac_hop: u16, relays: &[u16]) {
        let hop_node = self.nodes.get_mut(&mac_hop).expect("mac_hop exists");
        let fc = hop_node.next_fc();
        let seq = hop_node.next_nwk_seq();
        let mac_seq = hop_node.next_mac_seq();
        let aux_ieee = hop_node.ieee;
        let mut payload = Vec::with_capacity(2 + relays.len() * 2);
        payload.push(NWK_CMD_ROUTE_RECORD);
        payload.push(relays.len() as u8);
        for &r in relays {
            payload.extend_from_slice(&r.to_le_bytes());
        }
        let hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::command_secured(),
            dst_addr: COORD_SHORT,
            src_addr: src_short,
            radius: 10,
            seq_num: seq,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(fc, aux_ieee, 0);
        let enc = encrypt_nwk_frame(&hdr, &aux, &payload, &TEST_NWK_KEY).expect("RR encrypts");
        let frame = wrap_mac_data_spinel(COORD_SHORT, mac_hop, true, mac_seq, &enc);
        let _ = self.rx_and_tick(&frame);
    }

    fn send_network_status(
        &mut self,
        reporter_short: u16,
        status_code: u8,
        target_addr: Option<u16>,
    ) -> (HostEvent, Vec<Vec<u8>>) {
        let node = self
            .nodes
            .get_mut(&reporter_short)
            .expect("reporter exists");
        let fc = node.next_fc();
        let seq = node.next_nwk_seq();
        let mac_seq = node.next_mac_seq();
        let ieee = node.ieee;
        let payload = build_network_status_cmd(&NetworkStatusCmd {
            status_code,
            target_addr,
        });
        let hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::command_secured(),
            dst_addr: COORD_SHORT,
            src_addr: reporter_short,
            radius: 10,
            seq_num: seq,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(fc, ieee, 0);
        let enc = encrypt_nwk_frame(&hdr, &aux, &payload, &TEST_NWK_KEY).expect("NS encrypts");
        let frame = wrap_mac_data_spinel(COORD_SHORT, reporter_short, true, mac_seq, &enc);
        self.rx_and_tick(&frame)
    }

    fn send_route_reply(
        &mut self,
        mac_hop: u16,
        responder_addr: u16,
        route_req_id: u8,
        path_cost: u8,
        source_route: Option<Vec<u16>>,
    ) -> (HostEvent, Vec<Vec<u8>>) {
        let hop_node = self.nodes.get_mut(&mac_hop).expect("mac_hop exists");
        let fc = hop_node.next_fc();
        let seq = hop_node.next_nwk_seq();
        let mac_seq = hop_node.next_mac_seq();
        let aux_ieee = hop_node.ieee;
        let payload = build_route_reply_cmd(&RouteReplyCmd {
            options: 0,
            route_req_id,
            originator_addr: COORD_SHORT,
            responder_addr,
            path_cost,
            originator_ieee: None,
            responder_ieee: None,
        });
        let sr = source_route.map(|relays| SourceRouteSubframe {
            relay_index: 0,
            relays,
        });
        let mut fcf = NwkFrameControl::command_secured();
        fcf.source_route = sr.is_some();
        let hdr = NwkHeader {
            frame_ctrl: fcf,
            dst_addr: COORD_SHORT,
            src_addr: responder_addr,
            radius: 10,
            seq_num: seq,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: sr,
        };
        let aux = NwkAuxSecHeader::network_key(fc, aux_ieee, 0);
        let enc = encrypt_nwk_frame(&hdr, &aux, &payload, &TEST_NWK_KEY).expect("RREP encrypts");
        let frame = wrap_mac_data_spinel(COORD_SHORT, mac_hop, true, mac_seq, &enc);
        self.rx_and_tick(&frame)
    }
}

// ============================================================================
// Wire-Level Frame Builders & Validators (including IEEE 802.15.4 FCS check)
// ============================================================================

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

fn wrap_mac_data_spinel(
    mac_dst: u16,
    mac_src: u16,
    ack_request: bool,
    seq: u8,
    nwk_bytes: &[u8],
) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request,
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
            src_addr: Addr::Short(mac_src),
            aux_security: None,
            header_ies: &[],
            payload: nwk_bytes,
        },
        &mut psdu,
    )
    .expect("MAC data frame encodes");
    wrap_psdu_in_spinel(&psdu[..psdu_len])
}

fn build_mac_data_request_spinel(src_short: u16, seq: u8) -> Vec<u8> {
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
    .expect("MAC Data Request encodes");
    wrap_psdu_in_spinel(&psdu[..psdu_len])
}

fn sample_aps_zcl_report(aps_counter: u8, zcl_tsn: u8) -> Vec<u8> {
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, aps_counter, false).encode();
    let zcl = build_zcl_report_attributes(
        zcl_tsn,
        &[AttributeReport {
            attr_id: 0x0000,
            value: ZclValue::Bool(true),
        }],
    );
    aps.extend_from_slice(&zcl);
    aps
}

#[allow(clippy::too_many_arguments)]
fn build_incoming_nwk_data_spinel(
    mac_dst: u16,
    mac_src: u16,
    nwk_dst: u16,
    nwk_src: u16,
    aux_ieee: u64,
    radius: u8,
    nwk_seq: u8,
    nwk_fc: u32,
    end_device_initiator: bool,
    aps_payload: &[u8],
) -> Vec<u8> {
    let mut fcf = NwkFrameControl::data_secured();
    fcf.discover_route = NwkDiscoverRoute::Suppress;
    fcf.end_device_initiator = end_device_initiator;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, aps_payload, &TEST_NWK_KEY).expect("NWK encrypts");
    wrap_mac_data_spinel(mac_dst, mac_src, mac_dst != 0xFFFF, nwk_seq, &enc)
}

fn assert_valid_ieee802154_fcs(psdu: &[u8]) {
    assert!(psdu.len() >= 5, "PSDU too short for MAC header + FCS");
    let body = &psdu[..psdu.len() - 2];
    let expected = ieee802154_fcs(body);
    let actual = u16::from_le_bytes([psdu[psdu.len() - 2], psdu[psdu.len() - 1]]);
    assert_eq!(
        actual, expected,
        "IEEE 802.15.4 FCS mismatch (got {actual:#06x}, expected {expected:#06x})"
    );
}

fn extract_stream_raw_psdus_checked(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    frames
        .iter()
        .filter_map(|raw| {
            let sp = decode_spinel_frame(raw).ok()?;
            if sp.header.iid == Iid::Zigbee && sp.prop == Some(SpinelProp::StreamRaw) {
                assert_valid_ieee802154_fcs(sp.payload);
                Some(sp.payload.to_vec())
            } else {
                None
            }
        })
        .collect()
}

fn extract_decoded_nwk_tx(frames: &[Vec<u8>]) -> Vec<DecodedTxNwk> {
    extract_stream_raw_psdus_checked(frames)
        .into_iter()
        .filter_map(|psdu| {
            let mac = parse_frame(&psdu).ok()?;
            if mac.prefix.fcf.frame_type != FrameType::Data {
                return None;
            }
            let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).ok()?;
            Some(DecodedTxNwk {
                mac_dst: mac.prefix.dst_addr,
                mac_seq: mac.prefix.seq_num.unwrap_or(0),
                frame_pending: mac.prefix.fcf.frame_pending,
                nwk_hdr: dec.header,
                nwk_fc: dec.aux_sec.map_or(0, |a| a.frame_counter),
                nwk_payload: dec.payload,
            })
        })
        .collect()
}

fn encrypt_aps_command(
    aps_counter: u8,
    aps_fc: u32,
    src_ieee: u64,
    key: &[u8; 16],
    plaintext: &[u8],
) -> Vec<u8> {
    let aps_hdr = ApsHeader::command(aps_counter, true, false).encode();
    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::DataKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_fc,
        source_ieee: Some(src_ieee),
        key_seq_num: None,
    };
    let mut aad = Vec::with_capacity(aps_hdr.len() + aux.encoded_len());
    aad.extend_from_slice(&aps_hdr);
    aad.extend_from_slice(&aux.encode_crypto());
    let mut ct = plaintext.to_vec();
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, aux.sec_ctrl_crypto());
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        key,
        &nonce,
        &aad,
        &mut ct,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .expect("APS CCM* encrypt");

    let mut out = aps_hdr;
    out.extend_from_slice(&aux.encode_wire());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mic);
    out
}

/// Deterministic xorshift64 PRNG for reproducible fuzzing.
struct Xorshift64(u64);

impl Xorshift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

// ============================================================================
// AREA 1: Multi-Hop Passive-ACK Broadcast Propagation & 9 s BTT Saturation
//         (`05-3474-23` §3.6.6)
// ============================================================================

#[test]
fn area1_multihop_passive_ack_selective_retry_and_9s_btt_saturation() {
    let mut mesh = VirtualMesh::new(4, 2);

    // 4 symmetric routers (R1..R4) + 2 direct sleepy SEDs (S1, S2).
    let routers = [
        (0x1001u16, 0x0015_8D00_1100_0001u64),
        (0x1002u16, 0x0015_8D00_1100_0002u64),
        (0x1003u16, 0x0015_8D00_1100_0003u64),
        (0x1004u16, 0x0015_8D00_1100_0004u64),
    ];
    for &(short, ieee) in &routers {
        mesh.register_router(short, ieee, 1, 1);
    }
    let s1 = (0x2001u16, 0x0015_8D00_2200_0001u64);
    let s2 = (0x2002u16, 0x0015_8D00_2200_0002u64);
    mesh.join_direct_sed(s1.0, s1.1);
    mesh.join_direct_sed(s2.0, s2.1);

    // Originate multi-hop 0xFFFF broadcast (radius = 5) at t0.
    let t0 = mesh.now_us + 2_000_000;
    mesh.now_us = t0;
    let aps_payload = sample_aps_zcl_report(1, 1);
    assert!(mesh
        .host
        .enqueue_aps_broadcast(NWK_BROADCAST_ALL, 5, aps_payload.clone()));
    let tx0 = mesh.tick();
    let nwk0 = extract_decoded_nwk_tx(&tx0);
    assert_eq!(nwk0.len(), 1, "initial broadcast must be transmitted");
    let bcast_seq = nwk0[0].nwk_hdr.seq_num;
    let bcast_fc0 = nwk0[0].nwk_fc;
    assert_eq!(nwk0[0].nwk_hdr.src_addr, COORD_SHORT);
    assert_eq!(nwk0[0].nwk_hdr.dst_addr, NWK_BROADCAST_ALL);
    assert_eq!(nwk0[0].nwk_hdr.radius, 5);

    // Both direct SEDs must have the locally originated 0xFFFF broadcast buffered.
    assert_eq!(mesh.host.indirect_tx_len(s1.1), 1);
    assert_eq!(mesh.host.indirect_tx_len(s2.1), 1);
    mesh.src_match
        .assert_strict_invariant(&mesh.host, &[s1, s2], "after coord 0xFFFF bcast");

    // Subset A (R1, R2) relays the broadcast back; Subset B (R3, R4) drops it.
    for &(r_short, r_ieee) in &routers[0..2] {
        let fc = mesh.nodes.get_mut(&r_short).unwrap().next_fc();
        let relay = build_incoming_nwk_data_spinel(
            0xFFFF,
            r_short,
            NWK_BROADCAST_ALL,
            COORD_SHORT,
            r_ieee,
            4,
            bcast_seq,
            fc,
            false,
            &aps_payload,
        );
        let _ = mesh.rx(&relay).expect("passive-ACK relay accepted");
    }

    // Exact passive-ACK timeout boundary: `500 ms - 1 us` MUST NOT retry yet.
    let before = mesh.tick_to(t0 + NWK_PASSIVE_ACK_TIMEOUT_US - 1);
    assert!(
        extract_decoded_nwk_tx(&before).is_empty(),
        "passive-ACK retry must NOT fire at 500 ms - 1 us"
    );

    // At `500 ms + 1 us`, retry #1 MUST fire because R3 & R4 have not relayed yet.
    let at_retry1 = mesh.tick_to(t0 + NWK_PASSIVE_ACK_TIMEOUT_US + 1);
    let nwk_r1 = extract_decoded_nwk_tx(&at_retry1);
    assert_eq!(
        nwk_r1.len(),
        1,
        "passive-ACK retry #1 must fire at 500 ms + 1 us when subset B dropped"
    );
    assert_eq!(
        nwk_r1[0].nwk_hdr.seq_num, bcast_seq,
        "passive-ACK retry must preserve original NWK seq_num"
    );
    assert!(
        nwk_r1[0].nwk_fc > bcast_fc0,
        "passive-ACK retry must use a fresh NWK frame counter"
    );

    // Now Subset B (R3, R4) relays retry #1 -> passive-ACK fully satisfied!
    for &(r_short, r_ieee) in &routers[2..4] {
        let fc = mesh.nodes.get_mut(&r_short).unwrap().next_fc();
        let relay = build_incoming_nwk_data_spinel(
            0xFFFF,
            r_short,
            NWK_BROADCAST_ALL,
            COORD_SHORT,
            r_ieee,
            4,
            bcast_seq,
            fc,
            false,
            &aps_payload,
        );
        let _ = mesh.rx(&relay).expect("subset B passive-ACK accepted");
    }

    // After another 500 ms + 1 us, NO retry #2 may be emitted.
    let after_ack = mesh.tick_to(t0 + 2 * NWK_PASSIVE_ACK_TIMEOUT_US + 2);
    assert!(
        extract_decoded_nwk_tx(&after_ack).is_empty(),
        "passive-ACK satisfied by all 4 routers must cancel retry #2"
    );

    // Bounded retry exhaustion: second broadcast where subset B NEVER relays -> exactly 2 retries
    // at +500 ms and +1000 ms, and ZERO retry #3 at +1500 ms.
    let t1 = mesh.now_us + 2_000_000;
    mesh.now_us = t1;
    let aps2 = sample_aps_zcl_report(2, 2);
    assert!(mesh
        .host
        .enqueue_aps_broadcast(NWK_BROADCAST_ROUTERS, 5, aps2.clone()));
    let tx_init2 = mesh.tick();
    assert_eq!(extract_decoded_nwk_tx(&tx_init2).len(), 1);
    let r1_exhaust = mesh.tick_to(t1 + NWK_PASSIVE_ACK_TIMEOUT_US + 1);
    assert_eq!(
        extract_decoded_nwk_tx(&r1_exhaust).len(),
        1,
        "retry #1 must fire"
    );
    let r2_exhaust = mesh.tick_to(t1 + 2 * NWK_PASSIVE_ACK_TIMEOUT_US + 2);
    assert_eq!(
        extract_decoded_nwk_tx(&r2_exhaust).len(),
        1,
        "retry #2 must fire"
    );
    let r3_exhaust = mesh.tick_to(t1 + 3 * NWK_PASSIVE_ACK_TIMEOUT_US + 3);
    assert!(
        extract_decoded_nwk_tx(&r3_exhaust).is_empty(),
        "passive-ACK retries must stop after passive_ack_retries=2"
    );

    // Drain SED indirect queues before BTT saturation phase.
    let _ = mesh.poll_short(s1.0);
    let _ = mesh.poll_short(s2.0);
    mesh.src_match
        .assert_strict_invariant(&mesh.host, &[s1, s2], "after draining SEDs");

    // --- StormShaper 9 s BTT Sliding Window Saturation ---
    // Use a fresh host (no passive-ACK retries) to isolate exact 9 s BTT window boundaries.
    let mut btt_mesh = VirtualMesh::new(0, 0);
    let mut t = 10_000_000u64;
    let first_tx_ts = t;

    // Emit GENERAL_BCAST_MAX_ACTIVE (6) general multi-hop broadcasts spaced by 1 s.
    for i in 0..GENERAL_BCAST_MAX_ACTIVE {
        let payload = sample_aps_zcl_report((i + 10) as u8, (i + 10) as u8);
        assert!(btt_mesh
            .host
            .enqueue_aps_broadcast(NWK_BROADCAST_ROUTERS, 5, payload));
        let out = btt_mesh.tick_to(t);
        assert_eq!(
            extract_decoded_nwk_tx(&out).len(),
            1,
            "general broadcast #{i} within BTT budget must emit"
        );
        t += 1_000_000;
    }

    // Enqueue 7th general broadcast: BTT window has 6 active entries -> MUST be throttled!
    let p7 = sample_aps_zcl_report(99, 99);
    assert!(btt_mesh
        .host
        .enqueue_aps_broadcast(NWK_BROADCAST_ROUTERS, 5, p7));
    let throttled_before = btt_mesh.tick_to(first_tx_ts + BTT_WINDOW_US - 1);
    assert!(
        extract_decoded_nwk_tx(&throttled_before).is_empty(),
        "7th general broadcast must remain BTT-throttled at 9 s - 1 us"
    );

    // At `first_tx_ts + BTT_WINDOW_US + 1`, oldest BTR has expired -> 7th broadcast releases!
    let released = btt_mesh.tick_to(first_tx_ts + BTT_WINDOW_US + 1);
    assert_eq!(
        extract_decoded_nwk_tx(&released).len(),
        1,
        "7th general broadcast must release once oldest BTT slot ages past 9 s"
    );
}

#[test]
fn area1_single_router_gt6_originators_untrusted_flood_and_sed_0xffff_buffering() {
    let mut mesh = VirtualMesh::new(4, 0);
    let r1 = (0x1001u16, 0x0015_8D00_1100_0001u64);
    mesh.register_router(r1.0, r1.1, 1, 1);

    let s1 = (0x2001u16, 0x0015_8D00_2200_0001u64);
    let s2 = (0x2002u16, 0x0015_8D00_2200_0002u64);
    mesh.join_direct_sed(s1.0, s1.1);
    mesh.join_direct_sed(s2.0, s2.1);

    // 1. Single router R1 relaying broadcasts from 8 distinct originators (>6) within 9 s:
    //    Per 05-3474-23 §3.6.6 Table 3-81, per-src BTT cap is on originator `nwk_src`, NOT relayer R1.
    for i in 0..8u16 {
        let orig_short = 0x3001 + i;
        let fc = mesh.nodes.get_mut(&r1.0).unwrap().next_fc();
        let aps = sample_aps_zcl_report((i + 1) as u8, (i + 1) as u8);
        let frame = build_incoming_nwk_data_spinel(
            0xFFFF,
            r1.0,
            NWK_BROADCAST_RX_ON_IDLE,
            orig_short,
            r1.1,
            3,
            (i + 1) as u8,
            fc,
            false,
            &aps,
        );
        let ev = mesh.rx(&frame).expect("relayed broadcast handled");
        assert!(
            matches!(
                ev,
                HostEvent::ZclFrame { src_addr, .. } | HostEvent::AttributeReports { src_addr, .. }
                if src_addr == orig_short
            ),
            "originator {orig_short:#06x} relayed via single router R1 must NOT be blocked by per-relayer cap (got {ev:?})"
        );
    }

    // 2. Same originator 0x3001 sending 5 more broadcasts (total 6 = MAX_INCOMING_BTT_PER_SRC)
    //    succeeds, and the 7th within 9 s is capped!
    for seq in 2..=6u8 {
        let fc = mesh.nodes.get_mut(&r1.0).unwrap().next_fc();
        let aps = sample_aps_zcl_report(seq + 20, seq + 20);
        let frame = build_incoming_nwk_data_spinel(
            0xFFFF,
            r1.0,
            NWK_BROADCAST_RX_ON_IDLE,
            0x3001,
            r1.1,
            2,
            seq,
            fc,
            false,
            &aps,
        );
        let ev = mesh.rx(&frame).unwrap();
        assert!(
            matches!(
                ev,
                HostEvent::ZclFrame {
                    src_addr: 0x3001,
                    ..
                } | HostEvent::AttributeReports {
                    src_addr: 0x3001,
                    ..
                }
            ),
            "broadcast #{seq} from 0x3001 within cap 6 must succeed"
        );
    }
    let fc_7th = mesh.nodes.get_mut(&r1.0).unwrap().next_fc();
    let frame_7th = build_incoming_nwk_data_spinel(
        0xFFFF,
        r1.0,
        NWK_BROADCAST_RX_ON_IDLE,
        0x3001,
        r1.1,
        2,
        7,
        fc_7th,
        false,
        &sample_aps_zcl_report(30, 30),
    );
    let ev_7th = mesh.rx(&frame_7th).unwrap();
    assert_eq!(
        ev_7th,
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "7th concurrent broadcast from same originator 0x3001 within 9 s must be capped"
    );

    // 3. Untrusted flood (unknown/unbound aux_ieee while Permit-Join is open) MUST NEVER evict
    //    trusted BTRs (e.g. (0x3001, seq=1) and (0x3008, seq=8)).
    mesh.host.permit_join(60, mesh.now_us);
    for k in 0..10u16 {
        let fake_short = 0x5001 + k;
        let fake_ieee = 0x00AA_BBCC_0000_0001u64 + u64::from(k);
        let aps = sample_aps_zcl_report((k + 50) as u8, (k + 50) as u8);
        let frame = build_incoming_nwk_data_spinel(
            0xFFFF,
            fake_short,
            NWK_BROADCAST_RX_ON_IDLE,
            fake_short,
            fake_ieee,
            2,
            1,
            1,
            false,
            &aps,
        );
        let ev = mesh.rx(&frame).unwrap();
        if k < 4 {
            assert!(
                matches!(
                    ev,
                    HostEvent::ZclFrame { .. } | HostEvent::AttributeReports { .. }
                ),
                "untrusted broadcast #{k} within MAX_INCOMING_BTT_UNTRUSTED=4 allowed"
            );
        } else {
            assert_eq!(
                ev,
                HostEvent::IgnoredMacFrame(FrameType::Data),
                "untrusted broadcast #{k} beyond cap 4 must be dropped"
            );
        }
    }
    // Replay trusted (0x3001, seq=1) -> must STILL be deduplicated (never evicted by untrusted flood!).
    let fc_replay = mesh.nodes.get_mut(&r1.0).unwrap().next_fc();
    let replay_trusted = build_incoming_nwk_data_spinel(
        0xFFFF,
        r1.0,
        NWK_BROADCAST_RX_ON_IDLE,
        0x3001,
        r1.1,
        2,
        1,
        fc_replay,
        false,
        &sample_aps_zcl_report(1, 1),
    );
    assert_eq!(
        mesh.rx(&replay_trusted).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "trusted BTR (0x3001, seq=1) must NEVER be evicted by untrusted flood"
    );

    // Drain any delayed relays from earlier tests.
    let _ = mesh.advance_and_tick(100_000);

    // 4. `0xFFFF` from direct sleepy SED S1 buffers for S2 ONLY (never looped back to S1!).
    let s1_fc = mesh.nodes.get_mut(&s1.0).unwrap().next_fc();
    let s1_aps = sample_aps_zcl_report(77, 77);
    let s1_bcast = build_incoming_nwk_data_spinel(
        0xFFFF,
        s1.0,
        NWK_BROADCAST_ALL,
        s1.0,
        s1.1,
        3,
        42,
        s1_fc,
        true,
        &s1_aps,
    );
    let (ev_s1, _) = mesh.rx_and_tick(&s1_bcast);
    assert!(
        matches!(
            ev_s1,
            HostEvent::ZclFrame { src_addr, .. } | HostEvent::AttributeReports { src_addr, .. }
            if src_addr == s1.0
        ),
        "0xFFFF from direct child S1 must be accepted"
    );
    assert_eq!(
        mesh.host.indirect_tx_len(s1.1),
        0,
        "0xFFFF originated by S1 must NEVER be looped back into S1's indirect queue"
    );
    assert_eq!(
        mesh.host.indirect_tx_len(s2.1),
        1,
        "0xFFFF originated by S1 must be buffered for sibling sleepy child S2"
    );
    mesh.src_match
        .assert_strict_invariant(&mesh.host, &[s1, s2], "after S1 0xFFFF bcast");

    // S2 polls and receives the buffered broadcast with valid FCS and FPB=false.
    let (poll_ev, poll_tx) = mesh.poll_short(s2.0);
    assert_eq!(
        poll_ev,
        HostEvent::IndirectPoll {
            device_ieee: s2.1,
            frame_sent: true,
        }
    );
    let decoded = extract_decoded_nwk_tx(&poll_tx);
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0].mac_dst, Addr::Short(s2.0));
    assert!(
        !decoded[0].frame_pending,
        "last buffered frame must have FPB=0"
    );
    assert_eq!(decoded[0].nwk_hdr.src_addr, s1.0);
    assert_eq!(decoded[0].nwk_hdr.dst_addr, NWK_BROADCAST_ALL);
    assert!(!decoded[0].nwk_hdr.frame_ctrl.end_device_initiator);
    mesh.src_match.assert_strict_invariant(
        &mesh.host,
        &[s1, s2],
        "after S2 drained S1 0xFFFF bcast",
    );

    // Non-0xFFFF (0xFFFD) from S1 must NOT be buffered for S2.
    let s1_fc2 = mesh.nodes.get_mut(&s1.0).unwrap().next_fc();
    let s1_fffd = build_incoming_nwk_data_spinel(
        0xFFFF,
        s1.0,
        NWK_BROADCAST_RX_ON_IDLE,
        s1.0,
        s1.1,
        3,
        43,
        s1_fc2,
        true,
        &sample_aps_zcl_report(78, 78),
    );
    let _ = mesh.rx_and_tick(&s1_fffd);
    assert_eq!(
        mesh.host.indirect_tx_len(s2.1),
        0,
        "0xFFFD broadcast must NOT be buffered for sleepy child S2"
    );
}

// ============================================================================
// AREA 2: Asymmetric-Link Diamond Routing, MTORR, Failover & Competing RREPs
//         (`05-3474-23` §3.6.3–§3.6.4)
// ============================================================================

#[test]
fn area2_asymmetric_diamond_failover_mtorr_cooldown_and_30min_expiry() {
    let mut mesh = VirtualMesh::new(4, 0);

    // Diamond: Coord (0x0000) -> R1 (0x1001) / R2 (0x1002) -> R3 (0x2001) -> Target (0x3001)
    let r1 = (0x1001u16, 0x0015_8D00_AA00_0001u64);
    let r2 = (0x1002u16, 0x0015_8D00_AA00_0002u64);
    let r3 = 0x2001u16;
    let target = 0x3001u16;

    mesh.register_router(r1.0, r1.1, 1, 1);
    mesh.register_router(r2.0, r2.1, 1, 1);

    // Seed backup route [R3, R2] first, then primary route [R3, R1] via Route Records.
    mesh.advance_and_tick(10_000);
    mesh.send_route_record(target, r2.0, &[r3, r2.0]);
    mesh.advance_and_tick(10_000);
    mesh.send_route_record(target, r1.0, &[r3, r1.0]);
    assert_eq!(
        mesh.host.source_routes().get_relays(target),
        Some(&[r3, r1.0][..]),
        "primary route must initially traverse R1"
    );

    // R1 degrades to outgoing_cost == 0 (Link Status omits Coord).
    mesh.send_link_status(r1.0, &[]);
    assert_eq!(
        mesh.host.neighbors().get(r1.0).map(|n| n.outgoing_cost),
        Some(0),
        "R1 outgoing_cost must drop to 0"
    );

    // Trigger MAC NO_ACK on Target -> immediate failover from asymmetric R1 to healthy R2!
    mesh.host.handle_mac_no_ack_for_dst(target, mesh.now_us);
    assert_eq!(
        mesh.host.source_routes().get_relays(target),
        Some(&[r3, r2.0][..]),
        "asymmetric R1 failure must immediately fail over to backup route via R2"
    );

    // A fresh Route Record arriving via asymmetric R1 (outgoing_cost == 0) must NOT overwrite
    // the working primary route [R3, R2] (backup-only per LL11-2).
    mesh.advance_and_tick(10_000);
    mesh.send_route_record(target, r1.0, &[r3, r1.0]);
    assert_eq!(
        mesh.host.source_routes().get_relays(target),
        Some(&[r3, r2.0][..]),
        "Route Record via asymmetric R1 must NOT overwrite healthy primary [R3, R2]"
    );

    // Now sever R2 as well: degrade R2 and report SOURCE_ROUTE_FAILURE on Target.
    mesh.send_link_status(r2.0, &[]);
    // Drain any Link Status / pending TX before testing failover MTORR.
    let _ = mesh.advance_and_tick(1_000_000);
    // Exhaust primary [R3, R2] and backup [R3, R1] via Network Status(SOURCE_ROUTE_FAILURE).
    let (_, tx1) = mesh.send_network_status(r2.0, NWK_STATUS_SOURCE_ROUTE_FAILURE, Some(target));
    // First failure fails over to backup [R3, R1]; second exhausts all routes -> triggers failover MTORR!
    let (_, tx2) = mesh.send_network_status(r2.0, NWK_STATUS_SOURCE_ROUTE_FAILURE, Some(target));
    let combined: Vec<Vec<u8>> = tx1.into_iter().chain(tx2).collect();
    let mtorr_t0 = mesh.now_us;
    assert_eq!(
        mesh.host.source_routes().get_relays(target),
        None,
        "all routes for Target must be invalidated after severing both R1 and R2"
    );
    let mtorrs: Vec<_> = extract_decoded_nwk_tx(&combined)
        .into_iter()
        .filter(|f| f.nwk_payload.first() == Some(&NWK_CMD_ROUTE_REQUEST))
        .collect();
    assert_eq!(
        mtorrs.len(),
        1,
        "exhausting all routes must emit immediate failover MTORR"
    );

    // 30 s failover MTORR cooldown check: exhaust another target at `mtorr_t0 + 30 s - 1 us` -> suppressed!
    let target2 = 0x3002u16;
    mesh.host.seed_source_route(target2, &[r2.0], mesh.now_us);
    mesh.now_us = mtorr_t0 + ROUTE_FAILOVER_MTORR_COOLDOWN_US - 1;
    let (_, tx_suppressed) = mesh.send_network_status(r2.0, NWK_STATUS_LINK_FAILURE, Some(target2));
    assert!(
        extract_decoded_nwk_tx(&tx_suppressed)
            .iter()
            .all(|f| f.nwk_payload.first() != Some(&NWK_CMD_ROUTE_REQUEST)),
        "failover MTORR must be suppressed at 30 s - 1 us cooldown"
    );

    // At `mtorr_t0 + 30 s`, exhausting another target emits a new failover MTORR!
    let target3 = 0x3003u16;
    mesh.host.seed_source_route(target3, &[r2.0], mesh.now_us);
    mesh.now_us = mtorr_t0 + ROUTE_FAILOVER_MTORR_COOLDOWN_US;
    let (_, tx_allowed) = mesh.send_network_status(r2.0, NWK_STATUS_LINK_FAILURE, Some(target3));
    assert!(
        extract_decoded_nwk_tx(&tx_allowed)
            .iter()
            .any(|f| f.nwk_payload.first() == Some(&NWK_CMD_ROUTE_REQUEST)),
        "failover MTORR must fire again once 30 s cooldown has elapsed"
    );

    // 30-minute stale route expiry (`SOURCE_ROUTE_MAX_AGE_US = 1_800_000_000`).
    let stale_target = 0x3099u16;
    let seed_ts = mesh.now_us + 100_000;
    mesh.host.seed_source_route(stale_target, &[r1.0], seed_ts);
    mesh.host
        .tick_link_status(seed_ts + SOURCE_ROUTE_MAX_AGE_US - 1);
    assert_eq!(
        mesh.host.source_routes().get_relays(stale_target),
        Some(&[r1.0][..]),
        "source route must remain valid at 30 min - 1 us"
    );
    mesh.host
        .tick_link_status(seed_ts + SOURCE_ROUTE_MAX_AGE_US + 15_000_000);
    assert_eq!(
        mesh.host.source_routes().get_relays(stale_target),
        None,
        "source route must expire after 30 min"
    );
}

#[test]
fn area2_competing_rrep_cost_races_rreq_per_src_cap_and_fallback_loop_rejection() {
    let mut mesh = VirtualMesh::new(4, 0);
    let r1 = (0x1001u16, 0x0015_8D00_BB00_0001u64);
    let r2 = (0x1002u16, 0x0015_8D00_BB00_0002u64);
    let r3 = (0x1003u16, 0x0015_8D00_BB00_0003u64);
    let target = 0x3001u16;

    mesh.register_router(r1.0, r1.1, 1, 1);
    mesh.register_router(r2.0, r2.1, 1, 1);
    mesh.register_router(r3.0, r3.1, 1, 1);

    // 1. Competing Route-Reply cost race: `7 -> 5 -> 6 -> 5`.
    //    Originate unicast Route Request from Coordinator to Target.
    assert!(mesh
        .host
        .enqueue_route_request_at(target, 0, 10, mesh.now_us));
    let tx_rreq = mesh.tick();
    let rreq_nwk = extract_decoded_nwk_tx(&tx_rreq)
        .into_iter()
        .find(|f| f.nwk_payload.first() == Some(&NWK_CMD_ROUTE_REQUEST))
        .expect("originated Route Request emitted");
    let rreq_cmd = parse_route_request_cmd(&rreq_nwk.nwk_payload).expect("valid RREQ");
    let req_id = rreq_cmd.route_req_id;
    assert_eq!(rreq_cmd.dst_addr, target);

    // Reply #1: cost 7 via R1 -> accepted.
    let _ = mesh.send_route_reply(r1.0, target, req_id, 7, None);
    assert_eq!(
        mesh.host.source_routes().get_relays(target),
        Some(&[r1.0][..]),
        "first RREP (cost 7) must install primary route [R1]"
    );

    // Reply #2: cost 5 via R2 -> strictly lower (5 < 7) -> updates primary to [R2]!
    let _ = mesh.send_route_reply(r2.0, target, req_id, 5, None);
    assert_eq!(
        mesh.host.source_routes().get_relays(target),
        Some(&[r2.0][..]),
        "strictly lower RREP (cost 5 < 7) must update primary route to [R2]"
    );

    // Reply #3: cost 6 via R1 -> worse (6 >= 5) -> rejected, primary stays [R2]!
    let _ = mesh.send_route_reply(r1.0, target, req_id, 6, None);
    assert_eq!(
        mesh.host.source_routes().get_relays(target),
        Some(&[r2.0][..]),
        "worse RREP (cost 6 >= 5) must NOT overwrite primary [R2]"
    );

    // Reply #4: equal cost 5 via R1 -> NOT strictly lower -> rejected, primary stays [R2]!
    let _ = mesh.send_route_reply(r1.0, target, req_id, 5, None);
    assert_eq!(
        mesh.host.source_routes().get_relays(target),
        Some(&[r2.0][..]),
        "equal-cost RREP (cost 5 == 5) must NOT overwrite primary [R2]"
    );

    // Asymmetric-first-hop RREP (R3 outgoing_cost == 0) with cost 1 must NOT poison best_path_cost!
    mesh.send_link_status(r3.0, &[]);
    let _ = mesh.send_route_reply(r3.0, target, req_id, 1, None);
    assert_eq!(
        mesh.host.source_routes().get_relays(target),
        Some(&[r2.0][..]),
        "asymmetric RREP must NOT become primary"
    );
    // Now a valid symmetric RREP via R1 with cost 4 (< 5) MUST still be accepted!
    let _ = mesh.send_route_reply(r1.0, target, req_id, 4, None);
    assert_eq!(
        mesh.host.source_routes().get_relays(target),
        Some(&[r1.0][..]),
        "asymmetric RREP (cost 1) must NOT have poisoned best_path_cost; symmetric cost 4 (< 5) must win"
    );

    // 2. RouteDiscoveryTable per-source cap (MAX_ROUTE_DISCOVERY_PER_SRC = 4):
    //    R2 sends RREQ(id=10, cost=5) targeting Coordinator -> Coordinator replies with RREP.
    let send_incoming_rreq =
        |mesh: &mut VirtualMesh, src: u16, rreq_id: u8, path_cost: u8| -> Vec<DecodedTxNwk> {
            let node = mesh.nodes.get_mut(&src).unwrap();
            let fc = node.next_fc();
            let seq = node.next_nwk_seq();
            let mac_seq = node.next_mac_seq();
            let ieee = node.ieee;
            let payload = build_route_request_cmd(&RouteRequestCmd {
                options: 0,
                route_req_id: rreq_id,
                dst_addr: COORD_SHORT,
                path_cost,
                dst_ieee: None,
            });
            let hdr = NwkHeader {
                frame_ctrl: NwkFrameControl::command_secured(),
                dst_addr: NWK_BROADCAST_ROUTERS,
                src_addr: src,
                radius: 5,
                seq_num: seq,
                dst_ieee: None,
                src_ieee: None,
                multicast_ctrl: None,
                source_route: None,
            };
            let aux = NwkAuxSecHeader::network_key(fc, ieee, 0);
            let enc = encrypt_nwk_frame(&hdr, &aux, &payload, &TEST_NWK_KEY).unwrap();
            let frame = wrap_mac_data_spinel(0xFFFF, src, false, mac_seq, &enc);
            let (_, tx) = mesh.rx_and_tick(&frame);
            extract_decoded_nwk_tx(&tx)
                .into_iter()
                .filter(|f| f.nwk_payload.first() == Some(&NWK_CMD_ROUTE_REPLY))
                .collect()
        };

    let r2_first = send_incoming_rreq(&mut mesh, r2.0, 10, 5);
    assert_eq!(r2_first.len(), 1, "R2 initial RREQ must receive RREP");
    assert_eq!(
        parse_route_reply_cmd(&r2_first[0].nwk_payload)
            .unwrap()
            .route_req_id,
        10
    );

    // R1 floods 6 distinct route_req_ids across two 1 s windows (all within 10 s TTL).
    for id in 1..=6u8 {
        if id == 4 {
            mesh.now_us += 1_100_000;
        }
        let replies = send_incoming_rreq(&mut mesh, r1.0, id, 5);
        assert_eq!(replies.len(), 1, "R1 RREQ id={id} must receive RREP");
    }

    // R2 resends RREQ(id=10, cost=5) within 10 s TTL -> MUST still be deduplicated (0 RREPs),
    // proving R1's per-source cap evicted only R1's own oldest slot, NEVER R2's entry!
    let r2_dup = send_incoming_rreq(&mut mesh, r2.0, 10, 5);
    assert!(
        r2_dup.is_empty(),
        "R2's RouteDiscoveryTable entry must survive R1's 6-RREQ flood"
    );

    // 3. Fallback loop rejection + cyclic Route Record rejection:
    //    Seed R3's cached source route to contain `child_x` (`[child_x, r1.0]`).
    let child_x = 0x3055u16;
    let child_x_ieee = 0x0015_8D00_CC00_0055u64;
    mesh.host
        .seed_source_route(r3.0, &[child_x, r1.0], mesh.now_us);
    mesh.host.import_backup_device(child_x, child_x_ieee, None);
    // R3 reports StandardSecuredRejoin for child_x -> fallback route MUST NOT form cycle [r3, child_x, r1]!
    mesh.host
        .handle_update_device(
            r3.0,
            UpdateDeviceCommand {
                device_ieee: child_x_ieee,
                device_short: child_x,
                status: UpdateDeviceStatus::StandardSecuredRejoin,
            },
            mesh.now_us,
        )
        .unwrap();
    if let Some(relays) = mesh.host.source_routes().get_relays(child_x) {
        assert!(
            !relays.contains(&child_x),
            "fallback source route for child_x must NEVER contain child_x loop: {relays:?}"
        );
    }

    // Malformed Route Record with duplicate relay `[r1.0, r1.0]` must be rejected.
    let bad_target = 0x3066u16;
    mesh.send_route_record(bad_target, r1.0, &[r1.0, r1.0]);
    assert_eq!(
        mesh.host.source_routes().get_relays(bad_target),
        None,
        "Route Record with duplicate relay loop must be rejected"
    );
}

// ============================================================================
// AREA 3: 500-Step Seeded SED Aging, Roaming & `SrcMatchMirror` Invariant Fuzzer
//         (`05-3474-23` §3.6.10–§3.6.11, IEEE 802.15.4 §6.7.3)
// ============================================================================

#[test]
fn area3_seeded_500_step_sed_aging_roaming_and_src_match_mirror_fuzzer() {
    let mut mesh = VirtualMesh::new(8, 0);
    let mut rng = Xorshift64(0x5EED_CAFE_BEEF_1234);

    // 2 routers for roaming + 6 SEDs.
    let routers = [
        (0x1001u16, 0x0015_8D00_3300_0001u64),
        (0x1002u16, 0x0015_8D00_3300_0002u64),
    ];
    for &(r_short, r_ieee) in &routers {
        mesh.register_router(r_short, r_ieee, 1, 1);
    }

    let seds: [(u16, u64); 6] = [
        (0x2101, 0x0015_8D00_4400_0001),
        (0x2102, 0x0015_8D00_4400_0002),
        (0x2103, 0x0015_8D00_4400_0003),
        (0x2104, 0x0015_8D00_4400_0004),
        (0x2105, 0x0015_8D00_4400_0005),
        (0x2106, 0x0015_8D00_4400_0006),
    ];

    // Join all 6 SEDs initially.
    for &(short, ieee) in &seds {
        mesh.join_direct_sed(short, ieee);
        mesh.src_match
            .assert_strict_invariant(&mesh.host, &seds, "initial SED join");
    }

    // Track exact persistence boundary check (7.68 s +- 1 us) first.
    {
        let (s0_short, s0_ieee) = seds[0];
        let t_enq = mesh.now_us;
        assert!(mesh
            .host
            .enqueue_unicast_with_options(
                s0_short,
                1,
                1,
                CLUSTER_ON_OFF,
                PROFILE_HA,
                false,
                10,
                vec![0x11, 1, 0x01],
            )
            .is_some());
        let _ = mesh.tick_to(t_enq);
        assert_eq!(mesh.host.indirect_tx_len(s0_ieee), 1);
        mesh.src_match
            .assert_strict_invariant(&mesh.host, &seds, "persistence boundary enqueue");

        // At `7.68 s - 1 us`: MUST still be pending and in SrcMatch!
        let _ = mesh.tick_to(t_enq + MAC_TRANSACTION_PERSISTENCE_TIME_US - 1);
        assert_eq!(
            mesh.host.indirect_tx_len(s0_ieee),
            1,
            "indirect TX must NOT expire at 7.68 s - 1 us"
        );
        mesh.src_match
            .assert_strict_invariant(&mesh.host, &seds, "persistence boundary -1 us");

        // At `7.68 s + 1 us`: MUST expire and emit MacSrcMatch REMOVE!
        let _ = mesh.tick_to(t_enq + MAC_TRANSACTION_PERSISTENCE_TIME_US + 1);
        assert_eq!(
            mesh.host.indirect_tx_len(s0_ieee),
            0,
            "indirect TX must expire at 7.68 s + 1 us"
        );
        mesh.src_match
            .assert_strict_invariant(&mesh.host, &seds, "persistence boundary +1 us");
    }

    // Run 500 seeded fuzzer steps covering every SED lifecycle transition!
    let mut aps_seq: u8 = 2;
    let mut fpb_true_observed = 0usize;
    let mut fpb_false_observed = 0usize;
    let mut roam_events = 0usize;
    let mut timeout_negs = 0usize;
    let mut aged_leaves_observed = 0usize;

    for step in 0..500usize {
        let idx = rng.range(seds.len());
        let (short, ieee) = seds[idx];
        let op = rng.range(100);

        match op {
            // 0..32: Enqueue indirect unicast to SED (if currently a direct sleepy neighbor).
            0..=31 => {
                mesh.now_us += 50_000 + (rng.next_u64() % 200_000);
                if mesh.host.is_sleepy_direct_neighbor(short) {
                    aps_seq = aps_seq.wrapping_add(1);
                    let _ = mesh.host.enqueue_unicast_with_options(
                        short,
                        1,
                        1,
                        CLUSTER_ON_OFF,
                        PROFILE_HA,
                        false,
                        10,
                        vec![0x11, aps_seq, 0x01],
                    );
                }
                let _ = mesh.tick();
            }
            // 32..62: SED polls via MAC Data Request -> verify FPB bit + IEEE 802.15.4 FCS!
            32..=61 => {
                mesh.now_us += 25_000 + (rng.next_u64() % 150_000);
                let before_len = mesh.host.indirect_tx_len(ieee);
                let (ev, tx) = mesh.poll_short(short);
                if let HostEvent::IndirectPoll { frame_sent, .. } = ev {
                    if frame_sent {
                        let psdus = extract_stream_raw_psdus_checked(&tx);
                        assert!(
                            !psdus.is_empty(),
                            "step {step}: frame_sent=true must emit PSDU"
                        );
                        let mac = parse_frame(&psdus[0]).expect("valid MAC frame");
                        let after_len = mesh.host.indirect_tx_len(ieee);
                        if after_len > 0 {
                            assert!(
                                mac.prefix.fcf.frame_pending,
                                "step {step}: FPB must be 1 when {after_len} frames remain (before={before_len})"
                            );
                            fpb_true_observed += 1;
                        } else {
                            assert!(
                                !mac.prefix.fcf.frame_pending,
                                "step {step}: FPB must be 0 when indirect queue emptied"
                            );
                            fpb_false_observed += 1;
                        }
                        // Check if this was an orphan NWK Leave frame.
                        if let Ok(dec) =
                            decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE))
                        {
                            if dec.payload.first() == Some(&NWK_CMD_LEAVE) {
                                let leave = parse_leave_cmd(&dec.payload).unwrap();
                                assert!(leave.request && leave.rejoin && !leave.remove_children);
                                aged_leaves_observed += 1;
                            }
                        }
                    }
                }
            }
            // 62..72: Advance time across persistence expiry window (4 s .. 9 s).
            62..=71 => {
                let dt = 4_000_000 + (rng.next_u64() % 5_000_000);
                let _ = mesh.advance_and_tick(dt);
            }
            // 72..80: Negotiate End_Device_Timeout_Req (index 0 = 10 s, index 1 = 120 s).
            72..=79 => {
                mesh.now_us += 50_000;
                if mesh.host.is_sleepy_direct_neighbor(short) {
                    let req_idx = (rng.next_u64() % 2) as u8;
                    let node = mesh.nodes.get_mut(&short).unwrap();
                    let fc = node.next_fc();
                    let seq = node.next_nwk_seq();
                    let mac_seq = node.next_mac_seq();
                    let payload = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
                        requested_timeout: req_idx,
                        end_device_config: 0,
                    });
                    let mut fcf = NwkFrameControl::command_secured();
                    fcf.src_ieee = true;
                    let hdr = NwkHeader {
                        frame_ctrl: fcf,
                        dst_addr: COORD_SHORT,
                        src_addr: short,
                        radius: 1,
                        seq_num: seq,
                        dst_ieee: None,
                        src_ieee: Some(ieee),
                        multicast_ctrl: None,
                        source_route: None,
                    };
                    let aux = NwkAuxSecHeader::network_key(fc, ieee, 0);
                    let enc = encrypt_nwk_frame(&hdr, &aux, &payload, &TEST_NWK_KEY).unwrap();
                    let frame = wrap_mac_data_spinel(COORD_SHORT, short, true, mac_seq, &enc);
                    let _ = mesh.rx_and_tick(&frame);
                    timeout_negs += 1;
                }
            }
            // 80..88: Roam SED under a router via Device_annce or Update-Device(StandardSecuredRejoin).
            80..=87 => {
                mesh.now_us += 100_000;
                let (r_short, r_ieee) = routers[rng.range(routers.len())];
                if rng.range(2) == 0 {
                    // Multihop Device_annce relayed by router.
                    let r_node = mesh.nodes.get_mut(&r_short).unwrap();
                    let fc = r_node.next_fc();
                    let seq = r_node.next_nwk_seq();
                    let aps_cnt = r_node.next_aps_counter();
                    let mut zdo = ApsHeader::zdo(
                        ApsDeliveryMode::Broadcast,
                        ZDO_DEVICE_ANNCE,
                        aps_cnt,
                        false,
                    )
                    .encode();
                    let annce = DeviceAnnce {
                        tsn: aps_cnt,
                        nwk_addr: short,
                        ieee_addr: ieee,
                        capability: 0x00,
                    };
                    zdo.extend_from_slice(&annce.encode());
                    let frame = build_incoming_nwk_data_spinel(
                        0xFFFF,
                        r_short,
                        NWK_BROADCAST_RX_ON_IDLE,
                        short,
                        r_ieee,
                        3,
                        seq,
                        fc,
                        false,
                        &zdo,
                    );
                    let _ = mesh.rx_and_tick(&frame);
                } else {
                    // Router Update-Device(StandardSecuredRejoin).
                    let _ = mesh.host.handle_update_device(
                        r_short,
                        UpdateDeviceCommand {
                            device_ieee: ieee,
                            device_short: short,
                            status: UpdateDeviceStatus::StandardSecuredRejoin,
                        },
                        mesh.now_us,
                    );
                    let _ = mesh.tick();
                }
                roam_events += 1;
            }
            // 88..94: Rejoin SED back directly under Coordinator.
            88..=93 => {
                mesh.now_us += 100_000;
                mesh.join_direct_sed(short, ieee);
            }
            // 94..100: Advance time by 15 s to trigger child aging (especially for 10 s timeout SEDs).
            _ => {
                let _ = mesh.advance_and_tick(15_000_000);
            }
        }

        // THE CORE FUZZER INVARIANT: Checked after EVERY SINGLE ONE of the 500 steps!
        mesh.src_match.assert_strict_invariant(
            &mesh.host,
            &seds,
            &format!("fuzzer step {step} (op={op}, sed={short:#06x})"),
        );
    }

    assert!(
        fpb_true_observed > 0,
        "fuzzer must exercise FPB=1 multi-frame drain"
    );
    assert!(
        fpb_false_observed > 0,
        "fuzzer must exercise FPB=0 queue-empty drain"
    );
    assert!(roam_events > 0, "fuzzer must exercise SED roaming");
    assert!(
        timeout_negs > 0,
        "fuzzer must exercise End_Device_Timeout_Req"
    );
    assert!(
        aged_leaves_observed > 0 || mesh.src_match.short_inserts > 10,
        "fuzzer must exercise SrcMatch lifecycle extensively"
    );
}

#[test]
fn area3_orphan_leave_per_ieee_30s_cooldown_and_global_2_per_sec_rate_limit() {
    let mut mesh = VirtualMesh::new(6, 0);
    let seds: [(u16, u64); 4] = [
        (0x2201, 0x0015_8D00_5500_0001),
        (0x2202, 0x0015_8D00_5500_0002),
        (0x2203, 0x0015_8D00_5500_0003),
        (0x2204, 0x0015_8D00_5500_0004),
    ];

    // Join all 4 SEDs and negotiate index 0 (10 s) timeout on each.
    for &(short, ieee) in &seds {
        mesh.join_direct_sed(short, ieee);
        let node = mesh.nodes.get_mut(&short).unwrap();
        let fc = node.next_fc();
        let seq = node.next_nwk_seq();
        let mac_seq = node.next_mac_seq();
        let payload = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
            requested_timeout: 0, // 10 seconds
            end_device_config: 0,
        });
        let mut fcf = NwkFrameControl::command_secured();
        fcf.src_ieee = true;
        let hdr = NwkHeader {
            frame_ctrl: fcf,
            dst_addr: COORD_SHORT,
            src_addr: short,
            radius: 1,
            seq_num: seq,
            dst_ieee: None,
            src_ieee: Some(ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(fc, ieee, 0);
        let enc = encrypt_nwk_frame(&hdr, &aux, &payload, &TEST_NWK_KEY).unwrap();
        let frame = wrap_mac_data_spinel(COORD_SHORT, short, true, mac_seq, &enc);
        let _ = mesh.rx_and_tick(&frame);
        // Poll out End_Device_Timeout_Rsp.
        let (_, rsp_tx) = mesh.poll_short(short);
        let rsp_nwk = extract_decoded_nwk_tx(&rsp_tx);
        assert_eq!(
            rsp_nwk[0].nwk_payload.first(),
            Some(&NWK_CMD_END_DEVICE_TIMEOUT_RSP)
        );
        assert_eq!(mesh.host.end_device_timeout_secs(short), Some(10));
    }

    // Advance 20 s so all 4 SEDs age out.
    let _ = mesh.advance_and_tick(20_000_000);
    mesh.src_match
        .assert_strict_invariant(&mesh.host, &seds, "after aging out 4 SEDs");

    // Global 2/s orphan-leave rate limit: in the same 1 s window, seds[0] and seds[1] get
    // NWK Leave enqueued on poll, while seds[2] is rate-limited!
    let t_poll = mesh.now_us;
    let _ = mesh.poll_short(seds[0].0);
    assert_eq!(
        mesh.host.indirect_tx_len(seds[0].1),
        1,
        "1st aged-out SED poll must enqueue orphan NWK Leave"
    );
    let _ = mesh.poll_short(seds[1].0);
    assert_eq!(
        mesh.host.indirect_tx_len(seds[1].1),
        1,
        "2nd aged-out SED poll within 1 s must enqueue orphan NWK Leave"
    );
    let _ = mesh.poll_short(seds[2].0);
    assert_eq!(
        mesh.host.indirect_tx_len(seds[2].1),
        0,
        "3rd aged-out SED poll within 1 s must be blocked by global 2/s orphan-leave limit"
    );
    mesh.src_match
        .assert_strict_invariant(&mesh.host, &seds, "after global 2/s orphan-leave cap");

    // Drain seds[0]'s Leave frame and verify per-IEEE 30 s cooldown.
    let (_, tx_leave) = mesh.poll_short(seds[0].0);
    let leave_nwk = extract_decoded_nwk_tx(&tx_leave);
    assert_eq!(leave_nwk.len(), 1);
    assert_eq!(leave_nwk[0].nwk_payload.first(), Some(&NWK_CMD_LEAVE));

    // At `t_poll + 30 s - 1 us`: seds[0] polling again MUST NOT enqueue a second Leave.
    mesh.now_us = t_poll + AGED_OUT_LEAVE_COOLDOWN_US - 1;
    let _ = mesh.poll_short(seds[0].0);
    assert_eq!(
        mesh.host.indirect_tx_len(seds[0].1),
        0,
        "per-IEEE 30 s orphan-leave cooldown must block repeat Leave at 30 s - 1 us"
    );

    // At `t_poll + 30 s`: seds[0] polling again MUST enqueue a fresh Leave.
    mesh.now_us = t_poll + AGED_OUT_LEAVE_COOLDOWN_US;
    let _ = mesh.poll_short(seds[0].0);
    assert_eq!(
        mesh.host.indirect_tx_len(seds[0].1),
        1,
        "orphan Leave must be allowed again after 30 s per-IEEE cooldown"
    );
    mesh.src_match
        .assert_strict_invariant(&mesh.host, &seds, "after 30 s orphan-leave cooldown");
}

// ============================================================================
// AREA 4: Short-Address Conflict Resolution & `rejoin_poll_alias` Handoff
//         (`05-3474-23` §3.6.1.10.5, §3.4.3)
// ============================================================================

#[test]
fn area4_short_address_conflict_rejoin_poll_alias_handoff_and_5_report_storm() {
    let mut mesh = VirtualMesh::new(4, 0);
    let r1 = (0x1001u16, 0x0015_8D00_6600_0001u64);
    mesh.register_router(r1.0, r1.1, 1, 1);

    let s_old = 0x2222u16;
    let sed_ieee = 0x0015_8D00_7700_2222u64;
    mesh.join_direct_sed(s_old, sed_ieee);

    // Queue 2 stale indirect frames for S_old before conflict occurs.
    for c in 1..=2u8 {
        assert!(mesh
            .host
            .enqueue_unicast_with_options(
                s_old,
                1,
                1,
                CLUSTER_ON_OFF,
                PROFILE_HA,
                false,
                10,
                vec![0x11, c, 0x01],
            )
            .is_some());
        let _ = mesh.advance_and_tick(20_000);
    }
    assert_eq!(mesh.host.indirect_tx_len(sed_ieee), 2);
    assert!(mesh.src_match.has_short(s_old));
    assert!(mesh.src_match.has_ext(sed_ieee));

    // Router R1 reports NWK Network Status (0x0D ADDRESS_CONFLICT) for S_old!
    let t_conflict = mesh.now_us + 50_000;
    mesh.now_us = t_conflict;
    let (ev, _) = mesh.send_network_status(r1.0, NWK_STATUS_ADDRESS_CONFLICT, Some(s_old));
    assert_eq!(
        ev,
        HostEvent::NwkCommand {
            src_addr: r1.0,
            cmd_id: NWK_CMD_NETWORK_STATUS,
        }
    );

    // 1. New short address S_new != S_old bound to sed_ieee.
    let s_new = mesh
        .host
        .ieee_to_short(sed_ieee)
        .expect("SED must still be bound");
    assert_ne!(
        s_new, s_old,
        "conflict resolution must allocate a new short address"
    );

    // 2. Stale indirect frames purged — ONLY the unsolicited Rejoin Response is queued!
    assert_eq!(
        mesh.host.indirect_tx_len(sed_ieee),
        1,
        "2 stale indirect frames must be purged, leaving only 1 unsolicited Rejoin Response"
    );

    // 3. `rejoin_poll_alias` installed for S_old in SrcMatchMirror, along with S_new & sed_ieee.
    assert!(
        mesh.src_match.has_short(s_old),
        "S_old poll alias must be present in MacSrcMatchShortEntries"
    );
    assert!(
        mesh.src_match.has_short(s_new),
        "S_new must be present in MacSrcMatchShortEntries"
    );
    assert!(
        mesh.src_match.has_ext(sed_ieee),
        "SED ext addr must be present in MacSrcMatchExtEntries"
    );

    // Queue a follow-up unicast to S_new BEFORE SED polls with S_old, so we test full two-step
    // handoff: poll(S_old) -> Rejoin Response(S_new, FPB=1), then poll(S_new) -> follow-up(FPB=0)
    // tearing down both S_old alias and S_new from SrcMatch!
    assert!(mesh
        .host
        .enqueue_unicast_with_options(
            s_new,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            false,
            10,
            vec![0x11, 10, 0x01],
        )
        .is_some());
    let _ = mesh.advance_and_tick(20_000);
    assert_eq!(mesh.host.indirect_tx_len(sed_ieee), 2);

    // 4. SED polls with S_old -> receives NWK-encrypted Rejoin Response(S_new) with FPB=1!
    let (poll_old_ev, poll_old_tx) = mesh.poll_short(s_old);
    assert_eq!(
        poll_old_ev,
        HostEvent::IndirectPoll {
            device_ieee: sed_ieee,
            frame_sent: true,
        }
    );
    let nwk_old = extract_decoded_nwk_tx(&poll_old_tx);
    assert_eq!(nwk_old.len(), 1);
    assert_eq!(nwk_old[0].mac_dst, Addr::Short(s_old));
    assert_eq!(nwk_old[0].nwk_hdr.dst_addr, s_old);
    assert!(
        nwk_old[0].frame_pending,
        "FPB must be 1 when follow-up frame for S_new is queued behind Rejoin Response"
    );
    assert_eq!(
        nwk_old[0].nwk_payload.first(),
        Some(&NWK_CMD_REJOIN_RESPONSE)
    );
    let rsp = parse_rejoin_response_cmd(&nwk_old[0].nwk_payload).expect("valid Rejoin Response");
    assert_eq!(rsp.network_addr, s_new);
    assert_eq!(rsp.status, MAC_ASSOC_STATUS_SUCCESS);

    // 5. SED adopts S_new and polls with S_new -> receives follow-up frame (FPB=0), and
    //    tears down S_old alias + S_new + sed_ieee from SrcMatchMirror!
    let (poll_new_ev, poll_new_tx) = mesh.poll_short(s_new);
    assert_eq!(
        poll_new_ev,
        HostEvent::IndirectPoll {
            device_ieee: sed_ieee,
            frame_sent: true,
        }
    );
    let nwk_new = extract_decoded_nwk_tx(&poll_new_tx);
    assert_eq!(nwk_new.len(), 1);
    assert_eq!(nwk_new[0].mac_dst, Addr::Short(s_new));
    assert!(!nwk_new[0].frame_pending, "last frame must have FPB=0");
    assert_eq!(mesh.host.indirect_tx_len(sed_ieee), 0);
    assert!(
        !mesh.src_match.has_short(s_old),
        "S_old rejoin_poll_alias must be torn down from SrcMatch after drain"
    );
    assert!(
        !mesh.src_match.has_short(s_new),
        "S_new must be removed from SrcMatch after drain"
    );
    assert!(
        !mesh.src_match.has_ext(sed_ieee),
        "SED ext addr must be removed from SrcMatch after drain"
    );

    // 6. 5-report conflict storm within 30 s cooldown -> ALL 5 suppressed!
    let storm_offsets = [
        1_000_000u64,
        2_000_000,
        5_000_000,
        10_000_000,
        ADDR_CONFLICT_COOLDOWN_US - 1,
    ];
    for (i, &offset) in storm_offsets.iter().enumerate() {
        mesh.now_us = t_conflict + offset;
        let _ = mesh.send_network_status(r1.0, NWK_STATUS_ADDRESS_CONFLICT, Some(s_new));
        assert_eq!(
            mesh.host.ieee_to_short(sed_ieee),
            Some(s_new),
            "conflict storm report #{i} within 30 s cooldown must be suppressed"
        );
        assert_eq!(
            mesh.host.indirect_tx_len(sed_ieee),
            0,
            "suppressed conflict report #{i} must NOT enqueue another Rejoin Response"
        );
    }

    // At `t_conflict + 30 s`: cooldown elapsed -> new conflict report IS processed!
    mesh.now_us = t_conflict + ADDR_CONFLICT_COOLDOWN_US;
    let _ = mesh.send_network_status(r1.0, NWK_STATUS_ADDRESS_CONFLICT, Some(s_new));
    let s_newer = mesh.host.ieee_to_short(sed_ieee).unwrap();
    assert_ne!(
        s_newer, s_new,
        "conflict report after 30 s cooldown must reassign short address"
    );
    assert_eq!(mesh.host.indirect_tx_len(sed_ieee), 1);

    // Single-frame handoff (no follow-up): SED polls with s_new (the active alias) -> receives
    // Rejoin Response(s_newer, FPB=0) and immediately tears down s_new alias + s_newer + sed_ieee!
    let (p_ev, p_tx) = mesh.poll_short(s_new);
    assert_eq!(
        p_ev,
        HostEvent::IndirectPoll {
            device_ieee: sed_ieee,
            frame_sent: true,
        }
    );
    let p_nwk = extract_decoded_nwk_tx(&p_tx);
    assert_eq!(p_nwk.len(), 1);
    assert!(
        !p_nwk[0].frame_pending,
        "single Rejoin Response must have FPB=0"
    );
    assert_eq!(
        parse_rejoin_response_cmd(&p_nwk[0].nwk_payload)
            .unwrap()
            .network_addr,
        s_newer
    );
    assert!(!mesh.src_match.has_short(s_new));
    assert!(!mesh.src_match.has_short(s_newer));
    assert!(!mesh.src_match.has_ext(sed_ieee));
}

// ============================================================================
// AREA 5: Concurrent Unsecured Rejoin DoS vs Router Update-Device Isolation
//         + Multi-Layer Wraparound & Clock Regression
// ============================================================================

#[test]
fn area5_concurrent_unsecured_rejoin_dos_vs_router_update_device_isolation() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = 4;
    cfg.allow_rejoins_with_well_known_key = true;
    let mut host = ZigbeeHost::new(cfg);

    let t0 = 5_000_000u64;
    let router_short = 0x1001u16;
    let router_ieee = 0x0015_8D00_8800_0001u64;
    let router_tclk = [0x42u8; 16];
    host.import_backup_device(router_short, router_ieee, Some(router_tclk));

    // Legitimate known device D_legit with verified unique TCLK, plus two more for router cap test.
    let legit_short = 0x2001u16;
    let legit_ieee = 0x0015_8D00_8800_1001u64;
    host.import_backup_device(legit_short, legit_ieee, Some([0x55u8; 16]));
    let legit2_short = 0x2002u16;
    let legit2_ieee = 0x0015_8D00_8800_1002u64;
    host.import_backup_device(legit2_short, legit2_ieee, Some([0x56u8; 16]));
    let legit3_short = 0x2003u16;
    let legit3_ieee = 0x0015_8D00_8800_1003u64;
    host.import_backup_device(legit3_short, legit3_ieee, Some([0x57u8; 16]));

    // Known devices used by RF attacker to exhaust the unsecured_rejoin bucket (2/s closed).
    let spoof_known = [
        (0x2010u16, 0x0015_8D00_8800_2010u64),
        (0x2011u16, 0x0015_8D00_8800_2011u64),
        (0x2012u16, 0x0015_8D00_8800_2012u64),
    ];
    for &(s, e) in &spoof_known {
        host.import_backup_device(s, e, None);
    }

    // Helper: build unsecured NWK Rejoin Request Spinel frame.
    let build_unsecured_rejoin = |short: u16, ieee: u64, seq: u8| -> Vec<u8> {
        let req = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x08 });
        let mut fcf = NwkFrameControl::command_secured();
        fcf.security = false;
        fcf.src_ieee = true;
        let hdr = NwkHeader {
            frame_ctrl: fcf,
            dst_addr: COORD_SHORT,
            src_addr: short,
            radius: 1,
            seq_num: seq,
            dst_ieee: None,
            src_ieee: Some(ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        let mut nwk = hdr.encode();
        nwk.extend_from_slice(&req);
        wrap_mac_data_spinel(COORD_SHORT, short, true, seq, &nwk)
    };

    // 1. RF attacker floods BOTH unknown IEEEs (exhausting denied_rejoin_window_count) AND known
    //    IEEEs (exhausting unsecured_rejoin_window_count = 2/s when Permit-Join is closed)!
    for k in 0..6u16 {
        let f = build_unsecured_rejoin(0x4000 + k, 0x00DE_AD00_0000_0001 + u64::from(k), k as u8);
        let ev = host
            .handle_spinel_rx(&f, t0 + u64::from(k) * 1_000)
            .unwrap();
        if k >= 2 {
            assert_eq!(
                ev,
                HostEvent::IgnoredMacFrame(FrameType::Data),
                "unknown unsecured rejoin flood #{k} must be throttled"
            );
        }
    }
    for (idx, &(s, e)) in spoof_known.iter().enumerate() {
        let f = build_unsecured_rejoin(s, e, 20 + idx as u8);
        let ev = host
            .handle_spinel_rx(&f, t0 + 10_000 + (idx as u64) * 1_000)
            .unwrap();
        if idx >= 2 {
            assert_eq!(
                ev,
                HostEvent::IgnoredMacFrame(FrameType::Data),
                "known unsecured rejoin #{idx} beyond 2/s closed cap must be throttled"
            );
        }
    }
    let _ = host.tick(t0 + 20_000);

    // 2. Within the EXACT SAME 1-second window, TCLK-authenticated router sends
    //    APS-encrypted Update-Device(TrustCenterRejoin) for D_legit -> MUST SUCCEED!
    let send_router_tc_rejoin = |host: &mut ZigbeeHost,
                                 dev_short: u16,
                                 dev_ieee: u64,
                                 nwk_fc: u32,
                                 aps_fc: u32,
                                 aps_cnt: u8,
                                 ts: u64|
     -> (HostEvent, Vec<Vec<u8>>) {
        let upd = UpdateDeviceCommand {
            device_ieee: dev_ieee,
            device_short: dev_short,
            status: UpdateDeviceStatus::TrustCenterRejoin,
        };
        let aps = encrypt_aps_command(aps_cnt, aps_fc, router_ieee, &router_tclk, &upd.encode());
        let rx = build_incoming_nwk_data_spinel(
            COORD_SHORT,
            router_short,
            COORD_SHORT,
            router_short,
            router_ieee,
            5,
            (nwk_fc & 0xFF) as u8,
            nwk_fc,
            false,
            &aps,
        );
        let ev = host
            .handle_spinel_rx(&rx, ts)
            .expect("router Update-Device rx");
        let tx = host.tick(ts);
        (ev, tx)
    };

    let (ev1, tx1) =
        send_router_tc_rejoin(&mut host, legit_short, legit_ieee, 1, 1, 1, t0 + 50_000);
    assert!(
        matches!(
            ev1,
            HostEvent::UpdateDevice {
                parent_short,
                cmd: UpdateDeviceCommand {
                    device_ieee,
                    status: UpdateDeviceStatus::TrustCenterRejoin,
                    ..
                }
            } if parent_short == router_short && device_ieee == legit_ieee
        ),
        "TCLK-authenticated router Update-Device(TrustCenterRejoin) must NOT be starved by unsecured RF rejoin DoS (got {ev1:?})"
    );
    assert!(
        !extract_decoded_nwk_tx(&tx1).is_empty(),
        "coordinator must emit tunneled Transport-Key(NWK) to router"
    );

    // 3. Router's dedicated bucket still enforces its own 2/s closed limit: 2nd succeeds, 3rd throttled.
    let (ev2, _) =
        send_router_tc_rejoin(&mut host, legit2_short, legit2_ieee, 2, 2, 2, t0 + 60_000);
    assert!(matches!(ev2, HostEvent::UpdateDevice { .. }));
    let (ev3, _) =
        send_router_tc_rejoin(&mut host, legit3_short, legit3_ieee, 3, 3, 3, t0 + 70_000);
    assert_eq!(
        ev3,
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "router TC-rejoin bucket must still enforce its own 2/s closed cap on 3rd distinct device"
    );
}

#[test]
fn area5_multi_layer_wraparound_frame_counters_timestamps_seqs_and_clock_regression() {
    // --- 1. `now_us = 0` clean operation ---
    {
        let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
        cfg.max_end_device_children = 2;
        let mut host = ZigbeeHost::new(cfg);
        host.permit_join(60, 0);
        assert!(host.is_permit_join_open(0));
        assert!(host.enqueue_aps_broadcast(NWK_BROADCAST_ROUTERS, 3, sample_aps_zcl_report(1, 1)));
        let tx = host.tick(0);
        assert_eq!(extract_decoded_nwk_tx(&tx).len(), 1);
        let _ = host.expire_indirect_tx(0);
        let _ = host.tick_link_status(0);
    }

    // --- 2. `u32::MAX` NWK & APS frame counter exhaustion (NEVER wraps to 0) ---
    {
        let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
        let mut host = ZigbeeHost::new(cfg);
        host.raise_nwk_frame_counter(u32::MAX - 2);
        assert_eq!(host.next_nwk_frame_counter(), Ok(u32::MAX - 2));
        assert_eq!(host.next_nwk_frame_counter(), Ok(u32::MAX - 1));
        assert_eq!(
            host.next_nwk_frame_counter(),
            Err(HostError::Nwk(NwkError::FrameCounterExhausted)),
            "NWK frame counter must fail closed at u32::MAX and NEVER wrap to 0"
        );

        host.raise_aps_frame_counter(u32::MAX - 2);
        assert_eq!(host.next_aps_frame_counter(), Ok(u32::MAX - 2));
        assert_eq!(host.next_aps_frame_counter(), Ok(u32::MAX - 1));
        assert_eq!(
            host.next_aps_frame_counter(),
            Err(HostError::Nwk(NwkError::FrameCounterExhausted)),
            "APS frame counter must fail closed at u32::MAX and NEVER wrap to 0"
        );

        // Incoming NWK frame counter at u32::MAX - 1 accepted; u32::MAX and wrapped 0 rejected!
        let dev_short = 0x1234u16;
        let dev_ieee = 0x0015_8D00_AAAA_1234u64;
        host.import_backup_device(dev_short, dev_ieee, None);
        let ok_max_minus_1 = build_incoming_nwk_data_spinel(
            COORD_SHORT,
            dev_short,
            COORD_SHORT,
            dev_short,
            dev_ieee,
            5,
            1,
            u32::MAX - 1,
            false,
            &sample_aps_zcl_report(1, 1),
        );
        assert!(
            matches!(
                host.handle_spinel_rx(&ok_max_minus_1, 1_000_000).unwrap(),
                HostEvent::ZclFrame { .. } | HostEvent::AttributeReports { .. }
            ),
            "incoming NWK fc = u32::MAX - 1 must be accepted"
        );
        // Outgoing NWK encrypt helper must also reject u32::MAX; craft a raw wire frame with
        // fc = u32::MAX via CCM* directly to verify the RX path also rejects 0xFFFF_FFFF!
        let mut fcf_max = NwkFrameControl::data_secured();
        fcf_max.discover_route = NwkDiscoverRoute::Suppress;
        let hdr_max = NwkHeader {
            frame_ctrl: fcf_max,
            dst_addr: COORD_SHORT,
            src_addr: dev_short,
            radius: 5,
            seq_num: 2,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux_max = NwkAuxSecHeader::network_key(u32::MAX, dev_ieee, 0);
        let aps_max = sample_aps_zcl_report(2, 2);
        assert_eq!(
            encrypt_nwk_frame(&hdr_max, &aux_max, &aps_max, &TEST_NWK_KEY),
            Err(NwkError::FrameCounterExhausted),
            "encrypt_nwk_frame must refuse u32::MAX"
        );
        let hdr_bytes = hdr_max.encode();
        let mut aad = Vec::with_capacity(hdr_bytes.len() + aux_max.encoded_len());
        aad.extend_from_slice(&hdr_bytes);
        aad.extend_from_slice(&aux_max.encode_crypto());
        let nonce = build_zigbee_nonce(dev_ieee, u32::MAX, aux_max.sec_ctrl_crypto());
        let mut ct = aps_max;
        let mut mic = [0u8; 4];
        ccm_star_encrypt(
            &TEST_NWK_KEY,
            &nonce,
            &aad,
            &mut ct,
            SecurityLevel::EncMic32,
            &mut mic,
        )
        .unwrap();
        let mut wire_max = hdr_bytes;
        wire_max.extend_from_slice(&aux_max.encode_wire());
        wire_max.extend_from_slice(&ct);
        wire_max.extend_from_slice(&mic);
        let bad_u32_max = wrap_mac_data_spinel(COORD_SHORT, dev_short, true, 2, &wire_max);
        assert!(
            host.handle_spinel_rx(&bad_u32_max, 1_010_000).is_err(),
            "incoming NWK fc = u32::MAX must be rejected per 05-3474-23 §4.3.1.1"
        );
        let bad_wrap_0 = build_incoming_nwk_data_spinel(
            COORD_SHORT,
            dev_short,
            COORD_SHORT,
            dev_short,
            dev_ieee,
            5,
            3,
            0,
            false,
            &sample_aps_zcl_report(3, 3),
        );
        assert!(
            host.handle_spinel_rx(&bad_wrap_0, 1_020_000).is_err(),
            "incoming NWK fc wrapping to 0 after u32::MAX - 1 must be rejected as replay"
        );
    }

    // --- 3. `u64::MAX - 30 s` saturating timestamp progression up to `u64::MAX` ---
    {
        let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
        cfg.max_end_device_children = 2;
        let mut host = ZigbeeHost::new(cfg);
        let t_near_max = u64::MAX - 30_000_000;
        host.permit_join(60, t_near_max);
        assert!(host.is_permit_join_open(t_near_max));
        host.enqueue_indirect_tx_at(0x0015_8D00_9999_0001, vec![0x01; 12], t_near_max);
        let _ = host.tick(t_near_max);
        let _ = host.tick(t_near_max + 10_000_000);
        let _ = host.tick(u64::MAX - 1);
        let _ = host.tick(u64::MAX);
        let _ = host.tick_link_status(u64::MAX);
        assert!(host.enqueue_aps_broadcast(NWK_BROADCAST_ROUTERS, 3, sample_aps_zcl_report(1, 1)));
        let _ = host.tick(u64::MAX);
    }

    // --- 4. 8-bit wraparound `0xFE -> 0xFF -> 0x00 -> 0x01` for nwk_seq, mac_seq, route_req_id, aps_counter ---
    {
        let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
        cfg.shaper.unicast_pacing_us = 0;
        let mut host = ZigbeeHost::new(cfg);

        // Emit 260 MTORRs spaced by 2 s -> exercises `nwk_seq`, `mac_seq`, AND `route_req_id`
        // across the `0xFE -> 0xFF -> 0x00 -> 0x01` boundary!
        let mut nwk_seqs = Vec::with_capacity(260);
        let mut mac_seqs = Vec::with_capacity(260);
        let mut req_ids = Vec::with_capacity(260);
        let mut t = 1_000_000u64;
        for _ in 0..260 {
            assert!(host.enqueue_mtorr(true));
            let tx = host.tick(t);
            let decoded = extract_decoded_nwk_tx(&tx);
            assert_eq!(decoded.len(), 1);
            nwk_seqs.push(decoded[0].nwk_hdr.seq_num);
            mac_seqs.push(decoded[0].mac_seq);
            let rreq = parse_route_request_cmd(&decoded[0].nwk_payload).unwrap();
            req_ids.push(rreq.route_req_id);
            t += 2_000_000;
        }
        for (name, seqs) in [
            ("nwk_seq", &nwk_seqs),
            ("mac_seq", &mac_seqs),
            ("route_req_id", &req_ids),
        ] {
            let found_wrap = seqs.windows(4).any(|w| w == [0xFE, 0xFF, 0x00, 0x01]);
            assert!(
                found_wrap,
                "{name} must wrap cleanly across 0xFE -> 0xFF -> 0x00 -> 0x01"
            );
        }

        // `aps_counter` 8-bit wraparound + `ApsDupTable` across `0xFE -> 0xFF -> 0x00 -> 0x01`.
        let mut aps_cnts = Vec::with_capacity(260);
        for _ in 0..260 {
            aps_cnts.push(host.alloc_aps_counter());
        }
        assert!(
            aps_cnts.windows(4).any(|w| w == [0xFE, 0xFF, 0x00, 0x01]),
            "aps_counter must wrap cleanly across 0xFE -> 0xFF -> 0x00 -> 0x01"
        );
        let mut dup = ApsDupTable::default();
        for (i, &c) in [0xFEu8, 0xFF, 0x00, 0x01].iter().enumerate() {
            let ts = 1_000_000 + (i as u64) * 10_000;
            assert!(
                !dup.check_and_insert(0x1234, c, ts),
                "ApsDupTable must accept fresh counter {c:#04x} across wraparound"
            );
            assert!(
                dup.check_and_insert(0x1234, c, ts + 1_000),
                "ApsDupTable must deduplicate repeated counter {c:#04x}"
            );
        }
    }

    // --- 5. Clock regression (`50 s -> 10 s -> 60 s`) ---
    {
        let mut mesh = VirtualMesh::new(4, 0);
        let sed = (0x2301u16, 0x0015_8D00_9900_2301u64);
        mesh.now_us = 50_000_000;
        mesh.join_direct_sed(sed.0, sed.1);

        // Enqueue indirect frame at t = 50 s.
        assert!(mesh
            .host
            .enqueue_unicast_with_options(
                sed.0,
                1,
                1,
                CLUSTER_ON_OFF,
                PROFILE_HA,
                false,
                10,
                vec![0x11, 1, 0x01],
            )
            .is_some());
        let _ = mesh.tick_to(50_000_000);
        assert_eq!(mesh.host.indirect_tx_len(sed.1), 1);

        // Regress clock backwards to 10 s: MUST NOT panic and MUST NOT prematurely expire!
        let _ = mesh.tick_to(10_000_000);
        assert_eq!(
            mesh.host.indirect_tx_len(sed.1),
            1,
            "clock regression must NOT prematurely expire indirect TX"
        );
        mesh.src_match
            .assert_strict_invariant(&mesh.host, &[sed], "during clock regression");

        // Advance clock forward past 50 s + 7.68 s -> expires cleanly!
        let _ = mesh.tick_to(50_000_000 + MAC_TRANSACTION_PERSISTENCE_TIME_US + 1);
        assert_eq!(
            mesh.host.indirect_tx_len(sed.1),
            0,
            "indirect TX must expire normally after clock recovers past 50 s + 7.68 s"
        );
        mesh.src_match
            .assert_strict_invariant(&mesh.host, &[sed], "after clock recovery");
    }
}
