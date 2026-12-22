// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generates a synthetic IEEE 802.15.4 + Zigbee PRO / ZGP / Touchlink PCAP corpus
//! (`DLT_IEEE802_15_4_WITHFCS`, link-type 195) for independent cross-dissector
//! verification with Wireshark (`tshark`).
//!
//! Usage:
//!   cargo run -p zigbee-host --example gen_tshark_corpus -- <output.pcap>

use std::env;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::process;

use ieee802154_core::crc::verify_ieee802154_fcs;
use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use zigbee_host::aps::{
    build_aps_frag_ack_into, build_zcl_read_attributes, ApsDeliveryMode, ApsExtendedHeader,
    ApsFrameType, ApsHeader, CLUSTER_ON_OFF, CLUSTER_TOUCHLINK, PROFILE_HA, PROFILE_ZLL,
};
use zigbee_host::aps_zcl::{
    build_transport_key_aps, build_zcl_on_off, MatchDescReq, ZDO_MATCH_DESC_REQ,
};
use zigbee_host::green_power::{
    encode_gp_frame_into, encrypt_gp_frame_into, GpAppId, GpDirection, GpFrame, GpFrameType,
    GpSecurityLevel, GP_NWK_FCF_EXT_BIT, GP_NWK_FCF_PROTO_VER_GP,
};
use zigbee_host::nwk_layer::{
    build_end_device_timeout_rsp_cmd, build_leave_cmd, build_link_status_cmd, build_mtorr_cmd,
    build_network_status_cmd, build_network_update_cmd, build_rejoin_response_cmd,
    EndDeviceTimeoutRspCmd, LeaveCmd, LinkStatusEntry, NetworkStatusCmd, NetworkUpdateCmd,
    NwkDiscoverRoute, NwkFrameControl, NwkFrameType, NwkHeader, RejoinResponseCmd,
    SourceRouteSubframe, ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE,
    ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE, ED_TIMEOUT_STATUS_SUCCESS, NWK_BROADCAST_ROUTERS,
    NWK_CMD_ROUTE_RECORD, NWK_STATUS_ADDRESS_CONFLICT, NWK_STATUS_SOURCE_ROUTE_FAILURE,
    NWK_UPDATE_TYPE_PAN_ID_UPDATE,
};
use zigbee_host::security::{
    build_switch_key_aps, encrypt_nwk_frame, NwkAuxSecHeader, SwitchKeyCommand,
    TransportKeyCommand, ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::zdo::{build_zdo_mgmt_permit_joining_req, ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ};
use zigbee_host::{OnOffCmd, ZigbeeHost, ZigbeeHostConfig};

/// Synthetic test PAN ID (no personal identifiers).
const TEST_PAN_ID: u16 = 0x1A62;
/// Synthetic Coordinator IEEE address.
const COORD_IEEE: u64 = 0x0012_4B00_0102_0304;
/// Synthetic Router IEEE address.
const ROUTER_IEEE: u64 = 0x0012_4B00_0102_0311;
/// Synthetic Joining / End Device IEEE address.
const DEVICE_IEEE: u64 = 0x0012_4B00_0102_0312;
/// Synthetic Green Power Device IEEE address (AppID = 2).
const GPD_IEEE: u64 = 0x0012_4B00_0102_0322;
/// Synthetic Green Power Device 32-bit Source ID (AppID = 0).
const GPD_SRC_ID: u32 = 0x0123_4567;
/// Synthetic Touchlink target IEEE address.
const TOUCHLINK_TARGET_IEEE: u64 = 0x0012_4B00_0102_0333;

/// Synthetic Zigbee NWK key (well-known test vector, no personal secrets).
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

/// Synthetic Zigbee Green Power key (no personal secrets).
const TEST_GP_KEY: [u8; 16] = [
    0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
];

/// Standard libpcap link-layer header type: IEEE 802.15.4 with 2-byte CRC-16 FCS.
const DLT_IEEE802_15_4_WITHFCS: u32 = 195;

struct PcapWriter {
    out: BufWriter<File>,
    ts_sec: u32,
    ts_usec: u32,
    count: usize,
}

impl PcapWriter {
    fn create(path: &str) -> std::io::Result<Self> {
        let file = File::create(path)?;
        let mut out = BufWriter::new(file);
        // Global libpcap header (little-endian microsecond format, v2.4).
        out.write_all(&0xA1B2_C3D4u32.to_le_bytes())?;
        out.write_all(&2u16.to_le_bytes())?;
        out.write_all(&4u16.to_le_bytes())?;
        out.write_all(&0i32.to_le_bytes())?;
        out.write_all(&0u32.to_le_bytes())?;
        out.write_all(&65535u32.to_le_bytes())?;
        out.write_all(&DLT_IEEE802_15_4_WITHFCS.to_le_bytes())?;
        Ok(Self {
            out,
            ts_sec: 1_700_000_000,
            ts_usec: 0,
            count: 0,
        })
    }

    fn write_frame(&mut self, psdu_with_fcs: &[u8]) -> std::io::Result<()> {
        assert!(
            verify_ieee802154_fcs(psdu_with_fcs),
            "generated frame {} failed IEEE 802.15.4 FCS self-check",
            self.count + 1
        );
        let len = psdu_with_fcs.len() as u32;
        self.out.write_all(&self.ts_sec.to_le_bytes())?;
        self.out.write_all(&self.ts_usec.to_le_bytes())?;
        self.out.write_all(&len.to_le_bytes())?;
        self.out.write_all(&len.to_le_bytes())?;
        self.out.write_all(psdu_with_fcs)?;
        self.ts_usec += 100_000;
        if self.ts_usec >= 1_000_000 {
            self.ts_sec += 1;
            self.ts_usec -= 1_000_000;
        }
        self.count += 1;
        Ok(())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

fn build_mac_short(
    mac_seq: u8,
    dst_short: u16,
    src_short: u16,
    ack_request: bool,
    payload: &[u8],
) -> Vec<u8> {
    let builder = FrameBuilder {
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
        seq_num: Some(mac_seq),
        dst_pan_id: Some(TEST_PAN_ID),
        dst_addr: Addr::Short(dst_short),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).expect("build_frame MAC short");
    psdu[..len].to_vec()
}

fn build_nwk_secured(
    nwk_hdr: &NwkHeader,
    src_ieee: u64,
    frame_counter: u32,
    payload: &[u8],
) -> Vec<u8> {
    let aux = NwkAuxSecHeader::network_key(frame_counter, src_ieee, 0);
    encrypt_nwk_frame(nwk_hdr, &aux, payload, &TEST_NWK_KEY).expect("encrypt_nwk_frame")
}

fn main() {
    let Some(out_path) = env::args().nth(1) else {
        eprintln!("Usage: gen_tshark_corpus <output.pcap>");
        process::exit(2);
    };

    let mut pcap = PcapWriter::create(&out_path).unwrap_or_else(|e| {
        eprintln!("failed to create {out_path}: {e}");
        process::exit(1);
    });

    let mut mac_seq: u8 = 1;
    let mut nwk_seq: u8 = 1;
    let mut nwk_fc: u32 = 100;
    let mut aps_cnt: u8 = 1;

    let mut next_mac_seq = || {
        let s = mac_seq;
        mac_seq = mac_seq.wrapping_add(1);
        s
    };
    let mut next_nwk_seq = || {
        let s = nwk_seq;
        nwk_seq = nwk_seq.wrapping_add(1);
        s
    };
    let mut next_nwk_fc = || {
        let fc = nwk_fc;
        nwk_fc += 1;
        fc
    };
    let mut next_aps_cnt = || {
        let c = aps_cnt;
        aps_cnt = aps_cnt.wrapping_add(1);
        c
    };

    // -------------------------------------------------------------------------
    // Family 1: NWK-encrypted APS unicast ZCL On/Off command
    // -------------------------------------------------------------------------
    {
        let mut aps_payload =
            ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, next_aps_cnt(), true).encode();
        aps_payload.extend_from_slice(&build_zcl_on_off(1, OnOffCmd::On));
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x1234,
            src_addr: 0x0000,
            radius: 30,
            seq_num: next_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let enc_nwk = build_nwk_secured(&nwk_hdr, COORD_IEEE, next_nwk_fc(), &aps_payload);
        let mac = build_mac_short(next_mac_seq(), 0x1234, 0x0000, true, &enc_nwk);
        pcap.write_frame(&mac).expect("write frame 1");
    }

    // -------------------------------------------------------------------------
    // Family 2: 3-hop source-routed NWK-encrypted unicast
    // -------------------------------------------------------------------------
    {
        let mut aps_payload =
            ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, next_aps_cnt(), true).encode();
        aps_payload.extend_from_slice(&build_zcl_on_off(2, OnOffCmd::Off));
        let mut fcf = NwkFrameControl::data_secured();
        fcf.source_route = true;
        let nwk_hdr = NwkHeader {
            frame_ctrl: fcf,
            dst_addr: 0x4567,
            src_addr: 0x0000,
            radius: 30,
            seq_num: next_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: Some(SourceRouteSubframe {
                relay_index: 2,
                relays: vec![0x1001, 0x1002, 0x1003],
            }),
        };
        let enc_nwk = build_nwk_secured(&nwk_hdr, COORD_IEEE, next_nwk_fc(), &aps_payload);
        // Coordinator sends to relays[relay_index] = 0x1003.
        let mac = build_mac_short(next_mac_seq(), 0x1003, 0x0000, true, &enc_nwk);
        pcap.write_frame(&mac).expect("write frame 2");
    }

    // -------------------------------------------------------------------------
    // Family 3: NWK-encrypted groupcast & broadcast (0xFFFC)
    // -------------------------------------------------------------------------
    // Frame 3: APS Groupcast ZCL On/Off Toggle to Group 0x1001
    {
        let mut aps_payload =
            ApsHeader::groupcast_ha(0x1001, 1, CLUSTER_ON_OFF, next_aps_cnt()).encode();
        aps_payload.extend_from_slice(&build_zcl_on_off(3, OnOffCmd::Toggle));
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: NWK_BROADCAST_ROUTERS,
            src_addr: 0x0000,
            radius: 30,
            seq_num: next_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let enc_nwk = build_nwk_secured(&nwk_hdr, COORD_IEEE, next_nwk_fc(), &aps_payload);
        let mac = build_mac_short(next_mac_seq(), 0xFFFF, 0x0000, false, &enc_nwk);
        pcap.write_frame(&mac).expect("write frame 3");
    }

    // Frame 4: APS Broadcast ZDO Mgmt_Permit_Joining_req (0x0036) to 0xFFFC
    {
        let mut aps_payload = ApsHeader::zdo(
            ApsDeliveryMode::Broadcast,
            ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ,
            next_aps_cnt(),
            false,
        )
        .encode();
        aps_payload.extend_from_slice(&build_zdo_mgmt_permit_joining_req(1, 60, true));
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: NWK_BROADCAST_ROUTERS,
            src_addr: 0x0000,
            radius: 30,
            seq_num: next_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let enc_nwk = build_nwk_secured(&nwk_hdr, COORD_IEEE, next_nwk_fc(), &aps_payload);
        let mac = build_mac_short(next_mac_seq(), 0xFFFF, 0x0000, false, &enc_nwk);
        pcap.write_frame(&mac).expect("write frame 4");
    }

    // -------------------------------------------------------------------------
    // Family 4: NWK commands (Link Status 0x08, MTORR 0x01, Route Record 0x05,
    //           NWK Update 0x0A, Leave 0x04, End Device Timeout Rsp 0x0C)
    // -------------------------------------------------------------------------
    // Frame 5: Link Status (0x08)
    {
        let entries = [
            LinkStatusEntry {
                neighbor_addr: 0x1001,
                incoming_cost: 1,
                outgoing_cost: 1,
            },
            LinkStatusEntry {
                neighbor_addr: 0x1002,
                incoming_cost: 2,
                outgoing_cost: 1,
            },
        ];
        let cmd = build_link_status_cmd(&entries, true, true);
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::command_secured(),
            dst_addr: NWK_BROADCAST_ROUTERS,
            src_addr: 0x0000,
            radius: 1,
            seq_num: next_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let enc_nwk = build_nwk_secured(&nwk_hdr, COORD_IEEE, next_nwk_fc(), &cmd);
        let mac = build_mac_short(next_mac_seq(), 0xFFFF, 0x0000, false, &enc_nwk);
        pcap.write_frame(&mac).expect("write frame 5");
    }

    // Frame 6: MTORR (Route Request 0x01)
    {
        let cmd = build_mtorr_cmd(7, true);
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::command_secured(),
            dst_addr: NWK_BROADCAST_ROUTERS,
            src_addr: 0x0000,
            radius: 30,
            seq_num: next_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let enc_nwk = build_nwk_secured(&nwk_hdr, COORD_IEEE, next_nwk_fc(), &cmd);
        let mac = build_mac_short(next_mac_seq(), 0xFFFF, 0x0000, false, &enc_nwk);
        pcap.write_frame(&mac).expect("write frame 6");
    }

    // Frame 7: Route Record (0x05)
    {
        let cmd = [NWK_CMD_ROUTE_RECORD, 2, 0x01, 0x10, 0x02, 0x10];
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::command_secured(),
            dst_addr: 0x0000,
            src_addr: 0x4567,
            radius: 28,
            seq_num: next_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let enc_nwk = build_nwk_secured(&nwk_hdr, ROUTER_IEEE, 50, &cmd);
        let mac = build_mac_short(next_mac_seq(), 0x0000, 0x1002, true, &enc_nwk);
        pcap.write_frame(&mac).expect("write frame 7");
    }

    // Frame 8: NWK Update (0x0A)
    {
        let cmd = build_network_update_cmd(&NetworkUpdateCmd {
            update_type: NWK_UPDATE_TYPE_PAN_ID_UPDATE,
            epid: COORD_IEEE,
            update_id: 2,
            new_pan_id: 0x1A63,
        });
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::command_secured(),
            dst_addr: 0xFFFF,
            src_addr: 0x0000,
            radius: 30,
            seq_num: next_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let enc_nwk = build_nwk_secured(&nwk_hdr, COORD_IEEE, next_nwk_fc(), &cmd);
        let mac = build_mac_short(next_mac_seq(), 0xFFFF, 0x0000, false, &enc_nwk);
        pcap.write_frame(&mac).expect("write frame 8");
    }

    // Frame 9: NWK Leave (0x04)
    {
        let cmd = build_leave_cmd(&LeaveCmd {
            remove_children: false,
            request: true,
            rejoin: false,
        });
        let mut fcf = NwkFrameControl::command_secured();
        fcf.dst_ieee = true;
        fcf.src_ieee = true;
        let nwk_hdr = NwkHeader {
            frame_ctrl: fcf,
            dst_addr: 0x1234,
            src_addr: 0x0000,
            radius: 1,
            seq_num: next_nwk_seq(),
            dst_ieee: Some(ROUTER_IEEE),
            src_ieee: Some(COORD_IEEE),
            multicast_ctrl: None,
            source_route: None,
        };
        let enc_nwk = build_nwk_secured(&nwk_hdr, COORD_IEEE, next_nwk_fc(), &cmd);
        let mac = build_mac_short(next_mac_seq(), 0x1234, 0x0000, true, &enc_nwk);
        pcap.write_frame(&mac).expect("write frame 9");
    }

    // Frame 10: End Device Timeout Response (0x0C)
    {
        let cmd = build_end_device_timeout_rsp_cmd(&EndDeviceTimeoutRspCmd {
            status: ED_TIMEOUT_STATUS_SUCCESS,
            parent_info: ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE
                | ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE,
        });
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::command_secured(),
            dst_addr: 0x2001,
            src_addr: 0x0000,
            radius: 1,
            seq_num: next_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let enc_nwk = build_nwk_secured(&nwk_hdr, COORD_IEEE, next_nwk_fc(), &cmd);
        let mac = build_mac_short(next_mac_seq(), 0x2001, 0x0000, true, &enc_nwk);
        pcap.write_frame(&mac).expect("write frame 10");
    }

    // -------------------------------------------------------------------------
    // Family 5: APS-encrypted Transport-Key(NWK) under ZigBeeAlliance09 KTK
    //           + Switch-Key broadcast
    // -------------------------------------------------------------------------
    // Frame 11: Transport-Key(NWK) (APS cmd 0x05), unencrypted NWK, APS-encrypted under KTK
    {
        let tk = TransportKeyCommand {
            network_key: TEST_NWK_KEY,
            key_seq_num: 0,
            dst_ieee: DEVICE_IEEE,
            src_ieee: COORD_IEEE,
        };
        let aps_bytes = build_transport_key_aps(&tk, next_aps_cnt(), 1, &ZIGBEE_ALLIANCE_09_KEY)
            .expect("build_transport_key_aps");
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl {
                frame_type: NwkFrameType::Data,
                protocol_version: 2,
                discover_route: NwkDiscoverRoute::Suppress,
                multicast: false,
                security: false,
                source_route: false,
                dst_ieee: true,
                src_ieee: true,
                end_device_initiator: false,
            },
            dst_addr: 0x2001,
            src_addr: 0x0000,
            radius: 1,
            seq_num: next_nwk_seq(),
            dst_ieee: Some(DEVICE_IEEE),
            src_ieee: Some(COORD_IEEE),
            multicast_ctrl: None,
            source_route: None,
        };
        let mut nwk_frame = nwk_hdr.encode();
        nwk_frame.extend_from_slice(&aps_bytes);
        let mac = build_mac_short(next_mac_seq(), 0x2001, 0x0000, true, &nwk_frame);
        pcap.write_frame(&mac).expect("write frame 11");
    }

    // Frame 12: Switch-Key (APS cmd 0x09) broadcast, NWK-encrypted
    {
        let aps_bytes =
            build_switch_key_aps(&SwitchKeyCommand { key_seq_num: 1 }, next_aps_cnt(), true);
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: NWK_BROADCAST_ROUTERS,
            src_addr: 0x0000,
            radius: 30,
            seq_num: next_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let enc_nwk = build_nwk_secured(&nwk_hdr, COORD_IEEE, next_nwk_fc(), &aps_bytes);
        let mac = build_mac_short(next_mac_seq(), 0xFFFF, 0x0000, false, &enc_nwk);
        pcap.write_frame(&mac).expect("write frame 12");
    }

    // -------------------------------------------------------------------------
    // Family 6: APS-fragmented unicast block 0 (0x01) + block 1 (0x02)
    //           + Fragmented APS ACK
    // -------------------------------------------------------------------------
    {
        let frag_aps_counter = next_aps_cnt();
        let full_zcl =
            build_zcl_read_attributes(0x10, &[0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x0005]);
        let split = full_zcl.len() / 2;
        let (part0, part1) = full_zcl.split_at(split);

        // Frame 13: Fragmented APS Block 0 (fragmentation = 0x01, block_number = 0)
        let block0_hdr = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security: false,
            ack_request: true,
            extended_header: true,
            dst_endpoint: Some(1),
            group_id: None,
            cluster_id: Some(CLUSTER_ON_OFF),
            profile_id: Some(PROFILE_HA),
            src_endpoint: Some(1),
            aps_counter: frag_aps_counter,
            ext_hdr: Some(ApsExtendedHeader {
                fragmentation: 0x01,
                block_number: Some(0),
                ack_bitfield: None,
            }),
        };
        let mut aps0 = block0_hdr.encode();
        aps0.extend_from_slice(part0);
        let nwk_hdr0 = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x1234,
            src_addr: 0x0000,
            radius: 30,
            seq_num: next_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let enc0 = build_nwk_secured(&nwk_hdr0, COORD_IEEE, next_nwk_fc(), &aps0);
        let mac0 = build_mac_short(next_mac_seq(), 0x1234, 0x0000, true, &enc0);
        pcap.write_frame(&mac0).expect("write frame 13");

        // Frame 14: Fragmented APS Block 1 (fragmentation = 0x02, block_number = 1)
        let block1_hdr = ApsHeader {
            ext_hdr: Some(ApsExtendedHeader {
                fragmentation: 0x02,
                block_number: Some(1),
                ack_bitfield: None,
            }),
            ..block0_hdr
        };
        let mut aps1 = block1_hdr.encode();
        aps1.extend_from_slice(part1);
        let nwk_hdr1 = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x1234,
            src_addr: 0x0000,
            radius: 30,
            seq_num: next_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let enc1 = build_nwk_secured(&nwk_hdr1, COORD_IEEE, next_nwk_fc(), &aps1);
        let mac1 = build_mac_short(next_mac_seq(), 0x1234, 0x0000, true, &enc1);
        pcap.write_frame(&mac1).expect("write frame 14");

        // Frame 15: Fragmented APS ACK from 0x1234 -> 0x0000 acknowledging blocks 0 & 1
        let mut ack_buf = [0u8; 16];
        let ack_len = build_aps_frag_ack_into(&block0_hdr, 0, 0x03, &mut ack_buf);
        let nwk_hdr_ack = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x0000,
            src_addr: 0x1234,
            radius: 30,
            seq_num: next_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let enc_ack = build_nwk_secured(&nwk_hdr_ack, ROUTER_IEEE, 51, &ack_buf[..ack_len]);
        let mac_ack = build_mac_short(next_mac_seq(), 0x0000, 0x1234, true, &enc_ack);
        pcap.write_frame(&mac_ack).expect("write frame 15");
    }

    // -------------------------------------------------------------------------
    // Family 7: Zigbee Green Power (14-0563)
    //           EnOcean PTM 215Z SecLevel 2 (0x10) + SecLevel 3 (0x22)
    //           + AppID=2 FromGPD (0x21)
    // -------------------------------------------------------------------------
    // Frame 16: GP AppID=0 (SrcId), SecLevel 2 (MIC-32), Recall Scene 0 (0x10)
    {
        let gp = GpFrame {
            nwk_fcf: GP_NWK_FCF_PROTO_VER_GP | GP_NWK_FCF_EXT_BIT,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::SrcId,
            security_level: GpSecurityLevel::Full4ByteFc4ByteMic,
            security_key: false,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: Some(GPD_SRC_ID),
            src_ieee: None,
            endpoint: None,
            sec_frame_counter: Some(0x0000_0001),
            payload_offset: 0,
            command_id: 0x10,
            command_payload: &[],
            mic: None,
        };
        let mut gp_buf = [0u8; 64];
        let gp_len = encrypt_gp_frame_into(&gp, &TEST_GP_KEY, &mut gp_buf)
            .expect("encrypt_gp_frame_into SecLevel 2");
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
            seq_num: Some(next_mac_seq()),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::None,
            aux_security: None,
            header_ies: &[],
            payload: &gp_buf[..gp_len],
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let len = build_frame(&builder, &mut psdu).expect("build_frame GP SecLevel 2");
        pcap.write_frame(&psdu[..len]).expect("write frame 16");
    }

    // Frame 17: GP AppID=0 (SrcId), SecLevel 3 (ENC-MIC-32), Toggle (0x22)
    {
        let gp = GpFrame {
            nwk_fcf: GP_NWK_FCF_PROTO_VER_GP | GP_NWK_FCF_EXT_BIT,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::SrcId,
            security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            security_key: false,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: Some(GPD_SRC_ID),
            src_ieee: None,
            endpoint: None,
            sec_frame_counter: Some(0x0000_0002),
            payload_offset: 0,
            command_id: 0x22,
            command_payload: &[],
            mic: None,
        };
        let mut gp_buf = [0u8; 64];
        let gp_len = encrypt_gp_frame_into(&gp, &TEST_GP_KEY, &mut gp_buf)
            .expect("encrypt_gp_frame_into SecLevel 3");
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
            seq_num: Some(next_mac_seq()),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::None,
            aux_security: None,
            header_ies: &[],
            payload: &gp_buf[..gp_len],
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let len = build_frame(&builder, &mut psdu).expect("build_frame GP SecLevel 3");
        pcap.write_frame(&psdu[..len]).expect("write frame 17");
    }

    // Frame 18: GP AppID=2 (IEEE), SecLevel 3 (ENC-MIC-32), FromGPD On (0x21)
    {
        let gp = GpFrame {
            nwk_fcf: GP_NWK_FCF_PROTO_VER_GP | GP_NWK_FCF_EXT_BIT,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::Ieee,
            security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            security_key: false,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: None,
            src_ieee: Some(GPD_IEEE),
            endpoint: Some(1),
            sec_frame_counter: Some(0x0000_0003),
            payload_offset: 0,
            command_id: 0x21,
            command_payload: &[],
            mic: None,
        };
        let mut gp_buf = [0u8; 64];
        let gp_len = encrypt_gp_frame_into(&gp, &TEST_GP_KEY, &mut gp_buf)
            .expect("encrypt_gp_frame_into AppID=2");
        let builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(next_mac_seq()),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::Extended(GPD_IEEE),
            aux_security: None,
            header_ies: &[],
            payload: &gp_buf[..gp_len],
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let len = build_frame(&builder, &mut psdu).expect("build_frame GP AppID=2");
        pcap.write_frame(&psdu[..len]).expect("write frame 18");
    }

    // -------------------------------------------------------------------------
    // Family 8: Touchlink / Inter-PAN (11-0037) via ZigbeeHost::build_interpan_spinel_into
    //           Scan Request (0x00), Scan Response (0x01), Identify (0x06),
    //           Reset to Factory New (0x07), Inter-PAN Groupcast (APS FCF 0x0F)
    // -------------------------------------------------------------------------
    {
        let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(
            TEST_PAN_ID,
            COORD_IEEE,
            TEST_NWK_KEY,
            15,
        ));
        let mut sp_buf = [0u8; MAX_PSDU_LEN + 8];
        let tx_id: [u8; 4] = 0x1122_3344u32.to_le_bytes();
        let bcast_addr = [0xFF, 0xFF, 0, 0, 0, 0, 0, 0];
        let target_ieee_le = TOUCHLINK_TARGET_IEEE.to_le_bytes();

        // Frame 19: Touchlink Scan Request (0x00) - broadcast Inter-PAN
        let scan_req_zcl = [
            0x11, // ZCL FCF: Cluster-specific, Client->Server, DisableDefaultRsp
            0x01, // TSN
            0x00, // Scan Request
            tx_id[0], tx_id[1], tx_id[2], tx_id[3], // Inter-PAN Transaction ID
            0x05,     // Zigbee Info: Router (0x01) + RxOnWhenIdle (0x04)
            0x13,     // Touchlink Info: FactoryNew | AddrAssignment | LinkInitiator
        ];
        let sp_len = host
            .build_interpan_spinel_into(
                0xFFFF,
                0x02,
                bcast_addr,
                CLUSTER_TOUCHLINK,
                PROFILE_ZLL,
                &scan_req_zcl,
                &mut sp_buf,
            )
            .expect("build Touchlink Scan Request");
        pcap.write_frame(&sp_buf[3..sp_len])
            .expect("write frame 19");

        // Frame 20: Touchlink Scan Response (0x01) - unicast Extended Inter-PAN
        let mut scan_rsp_zcl = vec![
            0x19, // ZCL FCF: Cluster-specific, Server->Client, DisableDefaultRsp
            0x01, // TSN
            0x01, // Scan Response
            tx_id[0], tx_id[1], tx_id[2], tx_id[3], // Inter-PAN Transaction ID
            0x00,     // RSSI correction
            0x05,     // Zigbee Info: Router + RxOnWhenIdle
            0x03,     // Touchlink Info: FactoryNew + AddrAssignment
            0x10, 0x00, // Key bitmask (master key bit 4)
        ];
        scan_rsp_zcl.extend_from_slice(&0x5566_7788u32.to_le_bytes()); // Response ID
        scan_rsp_zcl.extend_from_slice(&COORD_IEEE.to_le_bytes()); // Extended PAN ID
        scan_rsp_zcl.push(0x01); // Network Update ID
        scan_rsp_zcl.push(15); // Logical Channel
        scan_rsp_zcl.extend_from_slice(&TEST_PAN_ID.to_le_bytes()); // PAN ID
        scan_rsp_zcl.extend_from_slice(&0x1234u16.to_le_bytes()); // Network Address
        scan_rsp_zcl.push(1); // Number of sub-devices
        scan_rsp_zcl.push(0); // Total group identifiers
                              // Single sub-device descriptor (included when number_of_sub_devices == 1)
        scan_rsp_zcl.push(1); // Endpoint ID
        scan_rsp_zcl.extend_from_slice(&PROFILE_HA.to_le_bytes()); // Profile ID
        scan_rsp_zcl.extend_from_slice(&0x0100u16.to_le_bytes()); // Device ID (On/Off Light)
        scan_rsp_zcl.push(0x01); // Version
        scan_rsp_zcl.push(0x00); // Group ID count
        let sp_len = host
            .build_interpan_spinel_into(
                TEST_PAN_ID,
                0x03,
                target_ieee_le,
                CLUSTER_TOUCHLINK,
                PROFILE_ZLL,
                &scan_rsp_zcl,
                &mut sp_buf,
            )
            .expect("build Touchlink Scan Response");
        pcap.write_frame(&sp_buf[3..sp_len])
            .expect("write frame 20");

        // Frame 21: Touchlink Identify Request (0x06)
        let identify_zcl = [
            0x11, // ZCL FCF: Cluster-specific, Client->Server, DisableDefaultRsp
            0x02, // TSN
            0x06, // Identify Request
            tx_id[0], tx_id[1], tx_id[2], tx_id[3], // Inter-PAN Transaction ID
            0x05, 0x00, // Identify Duration: 5 s
        ];
        let sp_len = host
            .build_interpan_spinel_into(
                TEST_PAN_ID,
                0x03,
                target_ieee_le,
                CLUSTER_TOUCHLINK,
                PROFILE_ZLL,
                &identify_zcl,
                &mut sp_buf,
            )
            .expect("build Touchlink Identify");
        pcap.write_frame(&sp_buf[3..sp_len])
            .expect("write frame 21");

        // Frame 22: Touchlink Reset to Factory New Request (0x07)
        let reset_fn_zcl = [
            0x11, // ZCL FCF: Cluster-specific, Client->Server, DisableDefaultRsp
            0x03, // TSN
            0x07, // Reset to Factory New Request
            tx_id[0], tx_id[1], tx_id[2], tx_id[3], // Inter-PAN Transaction ID
        ];
        let sp_len = host
            .build_interpan_spinel_into(
                TEST_PAN_ID,
                0x03,
                target_ieee_le,
                CLUSTER_TOUCHLINK,
                PROFILE_ZLL,
                &reset_fn_zcl,
                &mut sp_buf,
            )
            .expect("build Touchlink Reset to Factory New");
        pcap.write_frame(&sp_buf[3..sp_len])
            .expect("write frame 22");

        // Frame 23: Inter-PAN Groupcast (APS FCF 0x0F = InterPan | Group)
        let group_addr = [0x01, 0x10, 0, 0, 0, 0, 0, 0]; // Group 0x1001
        let group_zcl = build_zcl_on_off(4, OnOffCmd::On);
        let sp_len = host
            .build_interpan_spinel_into(
                0xFFFF,
                0x01,
                group_addr,
                CLUSTER_ON_OFF,
                PROFILE_ZLL,
                &group_zcl,
                &mut sp_buf,
            )
            .expect("build Inter-PAN Groupcast");
        pcap.write_frame(&sp_buf[3..sp_len])
            .expect("write frame 23");
    }

    // -------------------------------------------------------------------------
    // Family 9: Vendor / edge-case frames (QUIRK-10)
    //           NWK Network Status Address Conflict (0x0D) & Source Route Failure (0x0B),
    //           NWK Rejoin Response (0x07), ZDO Match_Desc_req (0x0006) for Legrand 0xFC01,
    //           and ZGP Commissioning (0xE0) GPDF (AppID=0, SecLevel=0 EnOcean PTM 215Z)
    // -------------------------------------------------------------------------
    // Frame 24: NWK Network Status (0x03) Address Conflict (0x0D) broadcast
    {
        let cmd = build_network_status_cmd(&NetworkStatusCmd {
            status_code: NWK_STATUS_ADDRESS_CONFLICT,
            target_addr: Some(0x2345),
        });
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::command_secured(),
            dst_addr: NWK_BROADCAST_ROUTERS,
            src_addr: 0x0000,
            radius: 30,
            seq_num: next_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let enc_nwk = build_nwk_secured(&nwk_hdr, COORD_IEEE, next_nwk_fc(), &cmd);
        let mac = build_mac_short(next_mac_seq(), 0xFFFF, 0x0000, false, &enc_nwk);
        pcap.write_frame(&mac).expect("write frame 24");
    }

    // Frame 25: NWK Network Status (0x03) Source Route Failure (0x0B)
    {
        let cmd = build_network_status_cmd(&NetworkStatusCmd {
            status_code: NWK_STATUS_SOURCE_ROUTE_FAILURE,
            target_addr: Some(0x4567),
        });
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::command_secured(),
            dst_addr: 0x0000,
            src_addr: 0x1002,
            radius: 30,
            seq_num: next_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let enc_nwk = build_nwk_secured(&nwk_hdr, ROUTER_IEEE, 52, &cmd);
        let mac = build_mac_short(next_mac_seq(), 0x0000, 0x1002, true, &enc_nwk);
        pcap.write_frame(&mac).expect("write frame 25");
    }

    // Frame 26: NWK Rejoin Response (0x07), NWK-secured
    {
        let cmd = build_rejoin_response_cmd(&RejoinResponseCmd {
            network_addr: 0x2001,
            status: 0x00,
        });
        let mut fcf = NwkFrameControl::command_secured();
        fcf.dst_ieee = true;
        fcf.src_ieee = true;
        let nwk_hdr = NwkHeader {
            frame_ctrl: fcf,
            dst_addr: 0x2001,
            src_addr: 0x0000,
            radius: 1,
            seq_num: next_nwk_seq(),
            dst_ieee: Some(DEVICE_IEEE),
            src_ieee: Some(COORD_IEEE),
            multicast_ctrl: None,
            source_route: None,
        };
        let enc_nwk = build_nwk_secured(&nwk_hdr, COORD_IEEE, next_nwk_fc(), &cmd);
        let mac = build_mac_short(next_mac_seq(), 0x2001, 0x0000, true, &enc_nwk);
        pcap.write_frame(&mac).expect("write frame 26");
    }

    // Frame 27: ZDO Match_Desc_req (0x0006) for Legrand custom cluster 0xFC01
    {
        let md_req = MatchDescReq {
            tsn: 0x21,
            nwk_addr_of_interest: 0xFFFD,
            profile_id: PROFILE_HA,
            in_clusters: vec![0xFC01],
            out_clusters: vec![],
        };
        let mut aps_payload = ApsHeader::zdo(
            ApsDeliveryMode::Broadcast,
            ZDO_MATCH_DESC_REQ,
            next_aps_cnt(),
            false,
        )
        .encode();
        aps_payload.extend_from_slice(&md_req.encode());
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0xFFFD,
            src_addr: 0x1234,
            radius: 30,
            seq_num: next_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let enc_nwk = build_nwk_secured(&nwk_hdr, ROUTER_IEEE, 53, &aps_payload);
        let mac = build_mac_short(next_mac_seq(), 0xFFFF, 0x1234, false, &enc_nwk);
        pcap.write_frame(&mac).expect("write frame 27");
    }

    // Frame 28: ZGP Commissioning (0xE0) GPDF (AppID=0, SecLevel=0, EnOcean PTM 215Z)
    {
        let gp = GpFrame {
            nwk_fcf: GP_NWK_FCF_PROTO_VER_GP | GP_NWK_FCF_EXT_BIT,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::SrcId,
            security_level: GpSecurityLevel::NoSecurity,
            security_key: false,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: Some(GPD_SRC_ID),
            src_ieee: None,
            endpoint: None,
            sec_frame_counter: None,
            payload_offset: 0,
            command_id: 0xE0,
            command_payload: &[0x02, 0x01], // DeviceID=On/Off Switch (0x02), Options=MACSeqNumCap
            mic: None,
        };
        let mut gp_buf = [0u8; 64];
        let gp_len = encode_gp_frame_into(&gp, &mut gp_buf).expect("encode_gp_frame_into 0xE0");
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
            seq_num: Some(next_mac_seq()),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::None,
            aux_security: None,
            header_ies: &[],
            payload: &gp_buf[..gp_len],
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let len = build_frame(&builder, &mut psdu).expect("build_frame GP Commissioning");
        pcap.write_frame(&psdu[..len]).expect("write frame 28");
    }

    pcap.flush().expect("flush pcap");
    println!("Wrote {} frames to {}", pcap.count, out_path);
}
