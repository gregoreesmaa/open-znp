// SPDX-License-Identifier: MIT OR Apache-2.0

//! Spinel Host-Controller Protocol (`draft-rquattle-spinel-unified-00` + `openthread-spinel.h`,
//! `docs/SPEC_INDEX.md` #6a–#6b):
//! - MultiPAN `IID 1` (`Iid::Zigbee`) initialization (`PHY_CHAN`, `MAC_15_4_PANID`,
//!   `MAC_15_4_SADDR`, `MAC_15_4_LADDR`, `MAX_CHILDREN`, `MAC_SRC_MATCH_ENABLED`).
//! - `SPINEL_PROP_STREAM_RAW` RX ingestion and zero-copy TX framing.
//! - `SPINEL_PROP_MAC_SRC_MATCH_{SHORT,EXT}_ENTRIES` insert/remove helpers for sleepy children.

use alloc::vec;
use alloc::vec::Vec;

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameError, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
#[cfg(feature = "radio-spinel")]
use ieee802154_core::spinel::{
    decode_spinel_frame, decode_stream_raw_rx, encode_spinel_frame, Iid, SpinelCmd, SpinelError,
    SpinelFrame, SpinelHeader, SpinelProp, SPINEL_MD_FLAG_BAD_FCS, SPINEL_MD_FLAG_TX,
};

#[cfg(feature = "radio-spinel")]
use crate::host::HostEvent;
use crate::host::{HostError, ZigbeeHost, COORDINATOR_SHORT_ADDR};

/// Internal 3-byte `PropValueSet(StreamRaw)` Spinel prefix constants (`IID = 1`, `cmd = 3`,
/// `prop = 113`). Used both by `radio-spinel` and as the internal tag stripped by `radio-direct`.
pub(in crate::host) const SPINEL_CMD_PROP_VALUE_SET: u8 = 0x03;
pub(in crate::host) const SPINEL_PROP_STREAM_RAW: u8 = 113;

#[inline]
const fn spinel_zigbee_header_byte(tid: u8) -> u8 {
    0x80 | (1 << 4) | (tid & 0x0F)
}

impl ZigbeeHost {
    /// Emit Spinel `IID 1` (`Iid::Zigbee`) configuration frames for initializing the RCP:
    /// `PhyChan`, `Mac154PanId`, `Mac154Saddr`, `Mac154Laddr`, `MaxChildren`, clearing
    /// `MacSrcMatchShortEntries` / `MacSrcMatchExtEntries`, and
    /// `MacSrcMatchEnabled` (`[1]`).
    #[cfg(feature = "radio-spinel")]
    pub fn init_spinel_frames(&mut self) -> Vec<Vec<u8>> {
        let pan = self.config.pan_id.to_le_bytes();
        let saddr = COORDINATOR_SHORT_ADDR.to_le_bytes();
        let laddr = self.config.ext_addr.to_be_bytes();
        let chan = [self.config.channel];
        let max_children = [self.config.max_end_device_children];
        let src_match_enabled = [1u8];

        vec![
            self.encode_spinel_set(SpinelProp::PhyChan, &chan),
            self.encode_spinel_set(SpinelProp::Mac154PanId, &pan),
            self.encode_spinel_set(SpinelProp::Mac154Saddr, &saddr),
            self.encode_spinel_set(SpinelProp::Mac154Laddr, &laddr),
            self.encode_spinel_set(SpinelProp::MaxChildren, &max_children),
            self.encode_spinel_set(SpinelProp::MacSrcMatchShortEntries, &[]),
            self.encode_spinel_set(SpinelProp::MacSrcMatchExtEntries, &[]),
            self.encode_spinel_set(SpinelProp::MacSrcMatchEnabled, &src_match_enabled),
        ]
    }

    /// Ingest an incoming Spinel `IID 1` frame from the RCP / bridge
    /// (`draft-rquattle-spinel-unified-00` §2, §5 `STREAM_RAW`).
    #[cfg(feature = "radio-spinel")]
    pub fn handle_spinel_rx(
        &mut self,
        raw_spinel: &[u8],
        now_us: u64,
    ) -> Result<HostEvent, HostError> {
        self.last_tick_us = self.last_tick_us.max(now_us);
        let sp = decode_spinel_frame(raw_spinel)?;
        if sp.header.iid != Iid::Zigbee {
            return Err(HostError::WrongIid(sp.header.iid));
        }
        if sp.prop != Some(SpinelProp::StreamRaw) {
            return Ok(HostEvent::SpinelControl {
                cmd: sp.cmd,
                prop: sp.prop,
            });
        }
        let (psdu, rx_lqi, verify_fcs) = match decode_stream_raw_rx(sp.payload) {
            Ok((p, meta)) => {
                if (meta.flags & (SPINEL_MD_FLAG_TX | SPINEL_MD_FLAG_BAD_FCS)) != 0
                    || meta.rx_error != 0
                {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                // Hardware RCP already validated CRC-16 (`SPINEL_MD_FLAG_BAD_FCS == 0`);
                // stock OpenThread RCPs may leave placeholder/stale trailing FCS bytes.
                (p, Some(meta.lqi), false)
            }
            Err(_) => (sp.payload, None, true),
        };
        self.handle_mac_psdu_rx_inner(psdu, rx_lqi, now_us, false, false, verify_fcs)
            .map(|(ev, _)| ev)
    }

    /// Build Spinel `PROP_VALUE_REMOVE` frames for `MAC_SRC_MATCH_SHORT_ENTRIES` and
    /// `MAC_SRC_MATCH_EXT_ENTRIES` (`openthread-spinel.h`) for `dst_ieee` and any temporary
    /// rejoin poll aliases.
    #[cfg(feature = "radio-spinel")]
    pub(in crate::host) fn build_src_match_remove_frames(&mut self, dst_ieee: u64) -> Vec<Vec<u8>> {
        let short_opt = self.ieee_to_short(dst_ieee);
        let mut frames = Vec::with_capacity(usize::from(short_opt.is_some()) + 1);
        if let Some(short_addr) = short_opt {
            frames.push(self.encode_spinel_remove(
                SpinelProp::MacSrcMatchShortEntries,
                &short_addr.to_le_bytes(),
            ));
        }
        frames.push(
            self.encode_spinel_remove(SpinelProp::MacSrcMatchExtEntries, &dst_ieee.to_be_bytes()),
        );
        frames.extend(self.remove_rejoin_poll_aliases_for_ieee(dst_ieee));
        frames
    }

    #[cfg(not(feature = "radio-spinel"))]
    pub(in crate::host) fn build_src_match_remove_frames(&mut self, dst_ieee: u64) -> Vec<Vec<u8>> {
        let _ = self.remove_rejoin_poll_aliases_for_ieee(dst_ieee);
        Vec::new()
    }

    /// Push Spinel `PROP_VALUE_INSERT` frames for `MAC_SRC_MATCH_SHORT_ENTRIES` and
    /// `MAC_SRC_MATCH_EXT_ENTRIES` directly onto `immediate_tx` without heap allocation.
    #[cfg(feature = "radio-spinel")]
    pub(in crate::host) fn push_src_match_insert_immediate(&mut self, dst_ieee: u64) {
        let mut buf = [0u8; 24];
        if let Some(short_addr) = self.ieee_to_short(dst_ieee) {
            if let Ok(len) = self.encode_spinel_cmd_into(
                SpinelCmd::PropValueInsert,
                SpinelProp::MacSrcMatchShortEntries,
                &short_addr.to_le_bytes(),
                &mut buf,
            ) {
                self.push_immediate_tx_slice(&buf[..len]);
            }
        }
        if let Ok(len) = self.encode_spinel_cmd_into(
            SpinelCmd::PropValueInsert,
            SpinelProp::MacSrcMatchExtEntries,
            &dst_ieee.to_be_bytes(),
            &mut buf,
        ) {
            self.push_immediate_tx_slice(&buf[..len]);
        }
    }

    #[cfg(not(feature = "radio-spinel"))]
    #[inline]
    pub(in crate::host) fn push_src_match_insert_immediate(&mut self, _dst_ieee: u64) {}

    /// Push a single `PROP_VALUE_INSERT(MacSrcMatchShortEntries)` onto `immediate_tx`.
    pub(in crate::host) fn push_src_match_insert_short_immediate(&mut self, short_addr: u16) {
        #[cfg(feature = "radio-spinel")]
        {
            let mut buf = [0u8; 24];
            if let Ok(len) = self.encode_spinel_cmd_into(
                SpinelCmd::PropValueInsert,
                SpinelProp::MacSrcMatchShortEntries,
                &short_addr.to_le_bytes(),
                &mut buf,
            ) {
                self.push_immediate_tx_slice(&buf[..len]);
            }
        }
        #[cfg(not(feature = "radio-spinel"))]
        let _ = short_addr;
    }

    /// Push a single `PROP_VALUE_REMOVE(MacSrcMatchShortEntries)` onto `immediate_tx`.
    pub(in crate::host) fn push_src_match_remove_short_immediate(&mut self, short_addr: u16) {
        #[cfg(feature = "radio-spinel")]
        self.push_spinel_remove_immediate(
            SpinelProp::MacSrcMatchShortEntries,
            &short_addr.to_le_bytes(),
        );
        #[cfg(not(feature = "radio-spinel"))]
        let _ = short_addr;
    }

    /// Push a single `PROP_VALUE_REMOVE(MacSrcMatchExtEntries)` onto `immediate_tx`.
    pub(in crate::host) fn push_src_match_remove_ext_immediate(&mut self, ieee: u64) {
        #[cfg(feature = "radio-spinel")]
        self.push_spinel_remove_immediate(SpinelProp::MacSrcMatchExtEntries, &ieee.to_be_bytes());
        #[cfg(not(feature = "radio-spinel"))]
        let _ = ieee;
    }

    /// Push a single Spinel `PROP_VALUE_REMOVE` frame directly onto `immediate_tx` without heap allocation.
    #[cfg(feature = "radio-spinel")]
    pub(in crate::host) fn push_spinel_remove_immediate(
        &mut self,
        prop: SpinelProp,
        payload: &[u8],
    ) {
        let mut buf = [0u8; 24];
        if let Ok(len) =
            self.encode_spinel_cmd_into(SpinelCmd::PropValueRemove, prop, payload, &mut buf)
        {
            self.push_immediate_tx_slice(&buf[..len]);
        }
    }

    /// Push Spinel `PROP_VALUE_REMOVE` frames for `MAC_SRC_MATCH_SHORT_ENTRIES`,
    /// `MAC_SRC_MATCH_EXT_ENTRIES`, and any temporary rejoin poll aliases directly onto
    /// `immediate_tx` without heap allocation.
    pub(in crate::host) fn push_src_match_remove_immediate(&mut self, dst_ieee: u64) {
        if let Some(short_addr) = self.ieee_to_short(dst_ieee) {
            self.push_src_match_remove_short_immediate(short_addr);
        }
        self.push_src_match_remove_ext_immediate(dst_ieee);
        self.push_remove_rejoin_poll_aliases_immediate(dst_ieee);
    }

    /// Wrap a raw IEEE 802.15.4 PSDU with the 3-byte `PropValueSet(StreamRaw)` prefix into `out`.
    pub(in crate::host) fn encode_stream_raw_psdu_into(
        &mut self,
        psdu: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let total = 3 + psdu.len();
        if psdu.len() > MAX_PSDU_LEN || out.len() < total {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        let tid = self.alloc_spinel_tid();
        out[0] = spinel_zigbee_header_byte(tid);
        out[1] = SPINEL_CMD_PROP_VALUE_SET;
        out[2] = SPINEL_PROP_STREAM_RAW;
        out[3..total].copy_from_slice(psdu);
        Ok(total)
    }

    /// Wrap a raw IEEE 802.15.4 PSDU with the 3-byte `PropValueSet(StreamRaw)` prefix into a `Vec`.
    pub(in crate::host) fn encode_stream_raw_psdu(&mut self, psdu: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 3 + psdu.len()];
        match self.encode_stream_raw_psdu_into(psdu, &mut out) {
            Ok(len) => {
                out.truncate(len);
                out
            }
            Err(_) => Vec::new(),
        }
    }

    /// Encode an IEEE 802.15.4 Data frame directly into a Spinel `IID 1` `PropValueSet(StreamRaw)`
    /// slice `out`, returning the total Spinel frame length written without heap allocation.
    pub(in crate::host) fn wrap_mac_data_spinel_into(
        &mut self,
        mac_dst: u16,
        ack_request: bool,
        nwk_frame: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        // MAC header (FCF 2 + seq 1 + dst_pan 2 + dst_short 2 + src_short 2 = 9) + FCS (2) = 11.
        let psdu_cap = nwk_frame.len() + 11;
        if psdu_cap > MAX_PSDU_LEN || out.len() < 3 + psdu_cap {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        let ack_request = ack_request && mac_dst < 0xFFF8;
        let tid = self.alloc_spinel_tid();
        let mac_seq = self.alloc_mac_seq();
        let frame_pending = mac_dst < 0xFFF8
            && !self.indirect_tx_queue.is_empty()
            && self
                .short_to_ieee
                .get(&mac_dst)
                .or_else(|| {
                    (!self.rejoin_poll_aliases.is_empty())
                        .then(|| self.rejoin_poll_aliases.get(&mac_dst))
                        .flatten()
                })
                .is_some_and(|ieee| self.indirect_tx_len(*ieee) > 0);
        let builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending,
                ack_request,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(mac_seq),
            dst_pan_id: Some(self.config.pan_id),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            aux_security: None,
            header_ies: &[],
            payload: nwk_frame,
        };
        // Spinel header (1B) + PropValueSet (1B: 3) + StreamRaw (1B: 113) = 3B prefix.
        out[0] = spinel_zigbee_header_byte(tid);
        out[1] = SPINEL_CMD_PROP_VALUE_SET;
        out[2] = SPINEL_PROP_STREAM_RAW;
        let psdu_len = build_frame(&builder, &mut out[3..])?;
        Ok(3 + psdu_len)
    }

    /// Encode an IEEE 802.15.4 Data frame directly into a Spinel `IID 1` `PropValueSet(StreamRaw)`
    /// `Vec<u8>`, avoiding an intermediate `psdu` stack buffer and copy.
    pub(in crate::host) fn wrap_mac_data_spinel(
        &mut self,
        mac_dst: u16,
        ack_request: bool,
        nwk_frame: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let psdu_cap = nwk_frame.len() + 11;
        if psdu_cap > MAX_PSDU_LEN {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        let mut out = vec![0u8; 3 + psdu_cap];
        let len = self.wrap_mac_data_spinel_into(mac_dst, ack_request, nwk_frame, &mut out)?;
        out.truncate(len);
        Ok(out)
    }

    /// Encode an IEEE 802.15.4 Data frame addressed to an extended 64-bit MAC destination
    /// (`AddrMode::Extended`) with `dst_pan_id = Some(self.config.pan_id)` and coordinator short
    /// source address directly into a Spinel `IID 1` `PropValueSet(StreamRaw)` `Vec<u8>`.
    ///
    /// Used for direct `Transport-Key(NWK)` so newly associated FFD routers receive the key even
    /// before programming `macShortAddress` into their radio RX filter.
    pub(in crate::host) fn wrap_mac_data_ext_dst_spinel(
        &mut self,
        dst_ieee: u64,
        ack_request: bool,
        nwk_frame: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        // MAC header (FCF 2 + seq 1 + dst_pan 2 + dst_ext 8 + src_short 2 = 15) + FCS (2) = 17.
        let psdu_cap = nwk_frame.len() + 17;
        if psdu_cap > MAX_PSDU_LEN {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        let tid = self.alloc_spinel_tid();
        let mac_seq = self.alloc_mac_seq();
        let frame_pending = self.indirect_tx_len(dst_ieee) > 0;
        let builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending,
                ack_request,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(mac_seq),
            dst_pan_id: Some(self.config.pan_id),
            dst_addr: Addr::Extended(dst_ieee),
            src_pan_id: None,
            src_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            aux_security: None,
            header_ies: &[],
            payload: nwk_frame,
        };
        let mut out = vec![0u8; 3 + psdu_cap];
        out[0] = spinel_zigbee_header_byte(tid);
        out[1] = SPINEL_CMD_PROP_VALUE_SET;
        out[2] = SPINEL_PROP_STREAM_RAW;
        let psdu_len = build_frame(&builder, &mut out[3..])?;
        out.truncate(3 + psdu_len);
        Ok(out)
    }

    #[cfg(feature = "radio-spinel")]
    pub(in crate::host) fn encode_spinel_cmd_into(
        &mut self,
        cmd: SpinelCmd,
        prop: SpinelProp,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, SpinelError> {
        let tid = if prop == SpinelProp::StreamRaw {
            self.alloc_spinel_tid()
        } else {
            0
        };
        let frame = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, tid),
            cmd,
            prop: Some(prop),
            payload,
        };
        encode_spinel_frame(&frame, out)
    }

    #[cfg(feature = "radio-spinel")]
    pub(in crate::host) fn encode_spinel_cmd(
        &mut self,
        cmd: SpinelCmd,
        prop: SpinelProp,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut out = vec![0u8; payload.len() + 16];
        match self.encode_spinel_cmd_into(cmd, prop, payload, &mut out) {
            Ok(len) => {
                out.truncate(len);
                out
            }
            Err(_) => Vec::new(),
        }
    }

    #[cfg(feature = "radio-spinel")]
    #[inline]
    pub(in crate::host) fn encode_spinel_set(
        &mut self,
        prop: SpinelProp,
        payload: &[u8],
    ) -> Vec<u8> {
        self.encode_spinel_cmd(SpinelCmd::PropValueSet, prop, payload)
    }

    #[cfg(feature = "radio-spinel")]
    #[inline]
    pub(in crate::host) fn encode_spinel_insert(
        &mut self,
        prop: SpinelProp,
        payload: &[u8],
    ) -> Vec<u8> {
        self.encode_spinel_cmd(SpinelCmd::PropValueInsert, prop, payload)
    }

    #[cfg(feature = "radio-spinel")]
    #[inline]
    pub(in crate::host) fn encode_spinel_remove(
        &mut self,
        prop: SpinelProp,
        payload: &[u8],
    ) -> Vec<u8> {
        self.encode_spinel_cmd(SpinelCmd::PropValueRemove, prop, payload)
    }

    pub(in crate::host) fn alloc_spinel_tid(&mut self) -> u8 {
        let t = self.spinel_tid;
        self.spinel_tid = (self.spinel_tid % 15) + 1;
        t
    }
}

#[cfg(all(test, feature = "radio-spinel"))]
mod tests {
    use super::*;
    use crate::host::ZigbeeHostConfig;

    #[test]
    fn r15_s12_2_encode_spinel_cmd_into_matches_encode_spinel_cmd() {
        let cfg = ZigbeeHostConfig::new(0x1A62, 0x0012_4B00_1122_3344, [0x5Au8; 16], 15);
        let mut h1 = ZigbeeHost::new(cfg.clone());
        let mut h2 = ZigbeeHost::new(cfg);

        let cases: &[(SpinelCmd, SpinelProp, &[u8])] = &[
            (
                SpinelCmd::PropValueSet,
                SpinelProp::StreamRaw,
                &[0x61, 0x88, 0x01, 0x62, 0x1A, 0x34, 0x12, 0x00, 0x00],
            ),
            (
                SpinelCmd::PropValueInsert,
                SpinelProp::MacSrcMatchShortEntries,
                &0x3456u16.to_le_bytes(),
            ),
            (
                SpinelCmd::PropValueRemove,
                SpinelProp::MacSrcMatchExtEntries,
                &0x0015_8D00_1234_5678u64.to_be_bytes(),
            ),
        ];
        let mut buf = [0u8; 3 + MAX_PSDU_LEN];
        for &(cmd, prop, payload) in cases {
            let expected = h1.encode_spinel_cmd(cmd, prop, payload);
            let len = h2
                .encode_spinel_cmd_into(cmd, prop, payload, &mut buf)
                .unwrap();
            assert_eq!(&buf[..len], expected.as_slice());
        }
    }
}
