// SPDX-License-Identifier: MIT OR Apache-2.0

//! Spinel `IID 1` TX/RX framing, TID tracking, radio recovery, `AF_DATA_CONFIRM`
//! correlation, and RAIL RSSI -> Zigbee LQI conversion.

use alloc::vec::Vec;

#[cfg(feature = "radio-direct")]
use zeroize::Zeroize;

use ieee802154_core::frame::MAX_PSDU_LEN;
#[cfg(feature = "radio-spinel")]
use ieee802154_core::spinel::{
    decode_spinel_frame, decode_stream_raw_rx, decode_uint21, encode_spinel_frame, Iid, SpinelCmd,
    SpinelFrame, SpinelHeader, SpinelProp, RADIO_CAPS_ENERGY_SCAN, SPINEL_MD_FLAG_BAD_FCS,
    SPINEL_MD_FLAG_TX,
};
use zigbee_host::{HostError, HostEvent, SpinelTxMeta, ZigbeeHost};
use zigbee_znp::{NvStore, ZnpStatus};

#[cfg(any(feature = "radio-spinel", feature = "radio-direct"))]
use super::effective_tx_power_for_channel;
#[cfg(any(feature = "radio-spinel", feature = "radio-direct"))]
use super::CH26_MAX_TX_POWER_DBM;
#[cfg(feature = "radio-direct")]
use super::COORD_SHORT_ADDR;
use super::{FrameQueue, ZigbeeNcp};

/// Snapshot of the active IEEE 802.15.4 radio-direct hardware configuration for driving
/// an onboard RAIL/EFR32 radio vtable without Spinel framing.
#[cfg(feature = "radio-direct")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectRadioConfig {
    /// Whether the Zigbee network is active and the radio should be enabled in RX.
    pub enabled: bool,
    /// Active IEEE 802.15.4 channel (`11..=26`), including temporary Inter-PAN overrides.
    pub channel: u8,
    /// Active 16-bit PAN ID.
    pub pan_id: u16,
    /// Coordinator 16-bit short address (`0x0000`).
    pub short_addr: u16,
    /// Coordinator 64-bit IEEE extended address.
    pub ext_addr: u64,
    /// Desired radio TX power in dBm.
    pub tx_power_dbm: i8,
    /// Whether the radio should stay in RX when idle.
    pub rx_on_when_idle: bool,
    /// Active Energy Detection scan channel mask (`None` when idle).
    pub energy_scan_mask: Option<u32>,
    /// Active Energy Detection scan per-channel duration in milliseconds (`0` when idle).
    pub energy_scan_period_ms: u16,
}

/// OpenThread `SPINEL_STATUS_*` values matching `specs/openthread-spinel.h` and `open-multipan`.
const SPINEL_STATUS_OK: u32 = 0;
const SPINEL_STATUS_BUSY: u32 = 12;
#[cfg(feature = "radio-spinel")]
const SPINEL_STATUS_PROP_NOT_FOUND: u32 = 13;
const SPINEL_STATUS_DROPPED: u32 = 14;
const SPINEL_STATUS_NO_ACK: u32 = 17;
const SPINEL_STATUS_CCA_FAILURE: u32 = 18;
/// OpenThread `SPINEL_STATUS_RESET__*` range (`112..=120`).
#[cfg(feature = "radio-spinel")]
const SPINEL_STATUS_RESET_MIN: u32 = 112;
#[cfg(feature = "radio-spinel")]
const SPINEL_STATUS_RESET_MAX: u32 = 120;
/// `SPINEL_PROP_MAC_ENERGY_SCAN_RESULT` (`57` / `0x39`): `[channel: u8, rssi_dbm: i8]`.
#[cfg(feature = "radio-spinel")]
const SPINEL_PROP_MAC_ENERGY_SCAN_RESULT: u32 = 57;
/// `SPINEL_SCAN_STATE_IDLE` (`0`).
#[cfg(feature = "radio-spinel")]
pub(super) const SPINEL_SCAN_STATE_IDLE: u8 = 0;

/// Default LQI reported on `AF_INCOMING_MSG` when bare-PSDU Spinel RX has no metadata.
const DEFAULT_LINK_QUALITY: u8 = 200;

/// Maximum time an async `PendingAfConfirm` entry may remain unresolved before
/// expiring with `AF_DATA_CONFIRM(ZnpStatus::ApsNoAck)` (15 seconds).
pub(super) const PENDING_AF_CONFIRM_TIMEOUT_US: u64 = 15_000_000;

/// Pending async `AF_DATA_CONFIRM` (`SWRA198` §3.2.2.1) for a unicast `AF_DATA_REQUEST*`
/// with `AF_ACK_REQUEST (0x10)` set, resolved on APS ACK (`0x00`) or retry exhaustion (`0xB7`).
/// Map MG24 RAIL RSSI (dBm) to Zigbee PRO 0..=255 LQI (`-90 dBm -> 0`, `-45 dBm -> 255`),
/// falling back to `raw_lqi` only when `rssi` is absent/invalid (`i8::MIN` or `127`).
#[inline]
pub fn rssi_to_zigbee_lqi(rssi: i8, raw_lqi: u8) -> u8 {
    if rssi == i8::MIN || rssi == 127 {
        return raw_lqi;
    }
    let r = i32::from(rssi);
    if r <= -90 {
        0
    } else if r >= -45 {
        255
    } else {
        (((r + 90) * 255 + 22) / 45) as u8
    }
}

/// Timeout for pending Spinel `PROP_LAST_STATUS` TX confirmations (2 s) so a lost UART status
/// never stalls Zigbee2MQTT.
pub(super) const SPINEL_TX_CONFIRM_TIMEOUT_US: u64 = 2_000_000;

/// Retry interval for re-asserting desired `PhyChan` after MG24 reports a mismatched
/// active channel (e.g. awaiting Thread two-party consensus during a Multi-PAN switch) (2 s).
#[cfg(feature = "radio-spinel")]
pub(super) const PHY_CHANNEL_SYNC_RETRY_INTERVAL_US: u64 = 2_000_000;

/// Maximum number of `PhyChan` re-assertion attempts per mismatch window (30 x 2 s = 60 s).
#[cfg(feature = "radio-spinel")]
pub(super) const PHY_CHANNEL_SYNC_MAX_ATTEMPTS: u8 = 30;

/// Maximum `immediate_tx` frames drained per flush burst in real RCP mode so bursts never
/// overflow MG24's 16-slot `zigbee_normal` arbiter queue.
const MAX_SPINEL_TX_BURST: usize = 12;

#[derive(Clone, Copy)]
pub(crate) struct PendingSpinelTxConfirm {
    pub(crate) enqueued_at_us: u64,
    pub(crate) unicast_dst: Option<u16>,
    pub(crate) af_confirm: Option<(u8, u8)>,
    pub(crate) aps_counter: Option<u8>,
    pub(crate) tid: u8,
}
const _: () = assert!(core::mem::size_of::<PendingSpinelTxConfirm>() <= 24);

#[derive(Clone, Copy)]
pub(crate) struct PendingNonAckAfConfirm {
    pub(crate) is_broadcast: bool,
    pub(crate) dst_addr: u16,
    pub(crate) aps_counter: u8,
    pub(crate) src_endpoint: u8,
    pub(crate) trans_id: u8,
    pub(crate) enqueued_at_us: u64,
}

#[derive(Clone, Copy)]
pub(super) struct PendingAfConfirm {
    pub(super) dst_addr: u16,
    pub(super) aps_counter: u8,
    pub(super) src_endpoint: u8,
    pub(super) trans_id: u8,
    pub(super) enqueued_at_us: u64,
}

impl<N: NvStore> ZigbeeNcp<N> {
    /// Shared raw IEEE 802.15.4 MAC PSDU RX ingress pipeline used by both
    /// `feed_spinel_frame` (`radio-spinel`) and `feed_raw_mac_frame` (`radio-direct`).
    ///
    /// Pass `verify_fcs = false` when the radio/RCP already validated CRC-16 in hardware
    /// (Silicon Labs RAIL `RAIL_RX_PACKET_READY_SUCCESS`, or OpenThread Spinel `StreamRaw`
    /// with `SPINEL_MD_FLAG_BAD_FCS == 0 && meta.rx_error == 0`), since hardware RCPs do not
    /// guarantee valid trailing 2-byte FCS values in delivered RX PSDUs.
    fn process_rx_psdu(
        &mut self,
        psdu: &[u8],
        rx_lqi_opt: Option<u8>,
        rx_rssi: Option<i8>,
        verify_fcs: bool,
        now_us: u64,
    ) -> Result<Option<HostEvent>, HostError> {
        // Reconcile/gate FC persistence BEFORE feeding RX to `ZigbeeHost` so no
        // auto-reply is encrypted with an unreconciled or unpersisted frame counter.
        if self.check_or_retry_fc_persist_blocked(now_us) {
            return Ok(None);
        }

        let (event, aps_meta) = match self.host.as_mut() {
            Some(host) => {
                if verify_fcs {
                    host.handle_mac_psdu_rx_raw_zero_alloc(psdu, rx_lqi_opt, now_us)?
                } else {
                    host.handle_mac_psdu_rx_raw_zero_alloc_hw_crc(psdu, rx_lqi_opt, now_us)?
                }
            }
            None => return Ok(None),
        };
        let rx_lqi = rx_lqi_opt.unwrap_or(DEFAULT_LINK_QUALITY);

        // Flush any immediate replies generated by `handle_mac_psdu_rx_raw_zero_alloc`
        // (Beacon response, Association response, Rejoin response, APS ACK,
        // ZDO auto-replies, TCLK Transport-Key/Confirm-Key).
        if let Some((new_ch, due_us)) = self.pending_channel_switch {
            if now_us >= due_us {
                self.apply_pending_channel_switch(new_ch.get(), now_us);
            }
        }
        if let Some((new_pan_id, due_us)) = self.pending_pan_id_switch {
            if now_us >= due_us {
                self.apply_pending_pan_id_switch(new_pan_id.get(), now_us);
            }
        }

        if !self.check_or_retry_fc_persist_blocked(now_us) {
            if let Some(due_us) = self.boot_mtorr_due_us {
                if now_us >= due_us.get() {
                    self.try_enqueue_boot_mtorr();
                }
            }
            self.flush_host_spinel(now_us);
        }

        // Translate `HostEvent` into ZNP AREQ indications + Trust Center actions.
        let aps_sec_event = aps_meta.as_ref().is_some_and(|m| m.security_use)
            || matches!(
                event,
                HostEvent::UpdateDevice { .. }
                    | HostEvent::TclkRequested { .. }
                    | HostEvent::TclkVerified { .. }
                    | HostEvent::TclkVerifyFailed { .. }
            );
        self.handle_host_event(&event, now_us, rx_lqi, rx_rssi, aps_meta);
        self.drain_canceled_aps_confirms_to_af_confirms();
        let (addr_table_dirty, rx_fc_dirty) = if let Some(host) = self.host.as_mut() {
            (host.take_addr_table_dirty(), host.take_rx_fc_dirty())
        } else {
            (false, false)
        };
        if addr_table_dirty {
            self.prune_stale_assoc_and_groups();
            self.snapshot_dirty = true;
        }
        if rx_fc_dirty {
            if aps_sec_event {
                self.snapshot_dirty = true;
            } else {
                self.rx_fc_snapshot_dirty = true;
            }
        }
        self.maybe_persist_host_fc(now_us);

        Ok(Some(event))
    }

    /// Feed one raw IEEE 802.15.4 MAC PSDU received directly from an onboard radio driver
    /// (e.g. Silicon Labs RAIL on MG21/MG24) without Spinel framing.
    #[cfg(feature = "radio-direct")]
    pub fn feed_raw_mac_frame(
        &mut self,
        psdu: &[u8],
        rssi_dbm: i8,
        lqi: u8,
        now_us: u64,
    ) -> Result<Option<HostEvent>, HostError> {
        self.last_tick_us = self.last_tick_us.max(now_us);
        if self.host.is_none() || psdu.len() < 3 || psdu.len() > MAX_PSDU_LEN {
            return Ok(None);
        }
        let derived_lqi = rssi_to_zigbee_lqi(rssi_dbm, lqi);
        let rx_rssi = (!matches!(rssi_dbm, i8::MIN | 127)).then_some(rssi_dbm);
        // RAIL validates CRC-16 in hardware before emitting `RAIL_RX_PACKET_READY_SUCCESS`.
        self.process_rx_psdu(psdu, Some(derived_lqi), rx_rssi, false, now_us)
    }

    /// Peek the next queued outbound raw IEEE 802.15.4 MAC PSDU frame as
    /// `(psdu, channel, ack_req, tx_token)` without removing it from the queue.
    ///
    /// Any leading non-`StreamRaw` control frames (e.g. Spinel property updates in
    /// dual-feature `radio-spinel` + `radio-direct` builds) are discarded first so the
    /// caller always sees the next raw PSDU ready for transmission.
    #[cfg(feature = "radio-direct")]
    pub fn peek_next_raw_mac_tx(&mut self) -> Option<(&[u8], u8, bool, u8)> {
        let mut skip_count = 0usize;
        let mut skip_bytes = 0usize;
        for &len_u16 in &self.spinel_tx.lens {
            let len = usize::from(len_u16).min(self.spinel_tx.buf.len().saturating_sub(skip_bytes));
            let frame = &self.spinel_tx.buf[skip_bytes..skip_bytes + len];
            if frame.len() > 3 && frame[1] == 0x03 && frame[2] == 113 {
                break;
            }
            skip_count += 1;
            skip_bytes += len;
        }
        if skip_count > 0 {
            if skip_count >= self.spinel_tx.lens.len() {
                self.spinel_tx.clear();
                return None;
            }
            self.spinel_tx.lens.drain(..skip_count);
            self.spinel_tx.buf[..skip_bytes].zeroize();
            self.spinel_tx.buf.drain(..skip_bytes);
        }
        let len = usize::from(*self.spinel_tx.lens.first()?).min(self.spinel_tx.buf.len());
        let frame = &self.spinel_tx.buf[..len];
        let channel = self.active_channel();
        let psdu = &frame[3..];
        let ack_req = psdu.first().is_some_and(|&b| (b & 0x20) != 0);
        let tx_token = frame[0] & 0x0F;
        Some((psdu, channel, ack_req, tx_token))
    }

    /// Remove the front queued frame from the outbound raw MAC TX queue without
    /// disturbing subsequent queued frames.
    #[cfg(feature = "radio-direct")]
    pub fn pop_front_raw_mac_tx(&mut self) -> bool {
        if self.spinel_tx.lens.is_empty() {
            return false;
        }
        let len = usize::from(self.spinel_tx.lens.remove(0));
        if self.spinel_tx.lens.is_empty() {
            self.spinel_tx.clear();
        } else {
            let end = len.min(self.spinel_tx.buf.len());
            self.spinel_tx.buf[..end].zeroize();
            self.spinel_tx.buf.drain(..end);
        }
        true
    }

    /// Return the sorted, deduplicated `(short_addrs, ext_addrs)` sets that currently have
    /// pending indirect TX frames for sleepy children or newly associating devices.
    #[cfg(feature = "radio-direct")]
    pub fn indirect_tx_src_match_addrs(&self) -> (Vec<u16>, Vec<u64>) {
        match self.host.as_ref() {
            Some(host) => host.indirect_tx_src_match_addrs(),
            None => (Vec::new(), Vec::new()),
        }
    }

    /// Populate caller-owned scratch buffers with the sorted, deduplicated
    /// `(short_addrs, ext_addrs)` sets that currently have pending indirect TX frames.
    #[cfg(feature = "radio-direct")]
    pub fn fill_indirect_tx_src_match_addrs(
        &self,
        short_out: &mut Vec<u16>,
        ext_out: &mut Vec<u64>,
    ) {
        if let Some(host) = self.host.as_ref() {
            host.fill_indirect_tx_src_match_addrs(short_out, ext_out);
        } else {
            short_out.clear();
            ext_out.clear();
        }
    }

    /// Drain all queued outbound raw IEEE 802.15.4 MAC PSDU frames through `f(psdu, channel, ack_req, tx_token)`.
    ///
    /// Strips the internal 3-byte `[hdr, 0x03, 113]` StreamRaw tag without heap allocation.
    #[cfg(feature = "radio-direct")]
    pub fn drain_raw_mac_tx_with(&mut self, mut f: impl FnMut(&[u8], u8, bool, u8)) {
        let channel = self.active_channel();
        self.spinel_tx.drain_with(|frame| {
            if frame.len() > 3 && frame[1] == 0x03 && frame[2] == 113 {
                let psdu = &frame[3..];
                let ack_req = psdu.first().is_some_and(|&b| (b & 0x20) != 0);
                let tx_token = frame[0] & 0x0F;
                f(psdu, channel, ack_req, tx_token);
            }
        });
    }

    /// Drain all queued outbound raw IEEE 802.15.4 MAC PSDU frames as owned [`zigbee_host::RawMacTx`] records.
    #[cfg(feature = "radio-direct")]
    pub fn drain_raw_mac_tx(&mut self) -> Vec<zigbee_host::RawMacTx> {
        let mut out = Vec::new();
        self.drain_raw_mac_tx_with(|psdu, channel, ack_req, _tx_token| {
            out.push(zigbee_host::RawMacTx {
                psdu: psdu.to_vec(),
                channel,
                ack_req,
                meta: SpinelTxMeta::Other,
            });
        });
        out
    }

    /// Notify the NCP that a radio-direct MAC TX completed with `status`
    /// (`0` = OK, `17` = NO_ACK, `14`/`18` = DROPPED/CCA_FAILURE).
    #[cfg(feature = "radio-direct")]
    pub fn on_radio_tx_done(&mut self, tx_token: u8, status: u8, now_us: u64) {
        self.last_tick_us = self.last_tick_us.max(now_us);
        self.handle_spinel_tx_status(tx_token, u32::from(status), now_us);
    }

    /// Deliver one radio-direct Energy Detection scan channel sample (and optional completion).
    #[cfg(feature = "radio-direct")]
    pub fn on_energy_scan_result(
        &mut self,
        channel: u8,
        rssi_dbm: i8,
        complete: bool,
        now_us: u64,
    ) {
        self.last_tick_us = self.last_tick_us.max(now_us);
        if (11..=26).contains(&channel) {
            if let Some(scan) = self.pending_ed_scan.as_mut() {
                let ed = ((i32::from(rssi_dbm.clamp(-90, -15)) + 90) * 255 / 75) as u8;
                scan.ed_values[usize::from(channel - 11)] = ed;
                scan.received_mask |= 1u32 << channel;
            }
        }
        if complete && self.pending_ed_scan.is_some() {
            self.finish_pending_ed_scan(ZnpStatus::Success.as_u8());
        }
    }

    /// Advertise whether the radio-direct driver supports hardware Energy Detection scans.
    #[cfg(feature = "radio-direct")]
    pub fn set_radio_supports_energy_scan(&mut self, supported: bool) {
        self.rcp_supports_energy_scan = supported;
    }

    /// Enable per-unicast TX token (`1..=15`) tracking for radio-direct mode so
    /// [`Self::on_radio_tx_done`] correlates `ZIGBEE_NCP_TX_NO_ACK` back to
    /// `ZigbeeHost::handle_mac_no_ack_for_dst` and single-in-flight pacing stays exact.
    #[cfg(feature = "radio-direct")]
    pub fn set_direct_radio_tx_tracking(&mut self, enabled: bool) {
        self.direct_radio_track_tx = enabled;
    }

    /// Synchronize the hardware-clamped TX power returned by `radio.set_tx_power` back into
    /// `ZigbeeNcp` and `ZnpServer`.
    #[cfg(feature = "radio-direct")]
    pub(crate) fn apply_direct_radio_tx_power(&mut self, actual_dbm: i8) {
        if self.active_channel() != 26
            || self
                .tx_power_dbm
                .is_none_or(|req| req <= CH26_MAX_TX_POWER_DBM)
        {
            self.tx_power_dbm = Some(actual_dbm);
        }
        self.server.set_tx_power(actual_dbm);
    }

    /// Snapshot the current radio-direct hardware configuration (`channel`, `pan_id`,
    /// `short_addr`, `ext_addr`, `tx_power_dbm`, `enabled`, `energy_scan_mask`).
    #[cfg(feature = "radio-direct")]
    pub fn radio_config_snapshot(&self) -> DirectRadioConfig {
        let enabled = self.host.is_some();
        let channel = self
            .server
            .interpan_channel()
            .or_else(|| self.host.as_ref().map(|h| h.config().channel))
            .unwrap_or_else(|| self.server.channel());
        let pan_id = self
            .host
            .as_ref()
            .map_or_else(|| self.server.pan_id(), |h| h.config().pan_id);
        let ext_addr = self
            .host
            .as_ref()
            .map_or(self.coordinator_ieee, |h| h.config().ext_addr);
        let tx_power_dbm = effective_tx_power_for_channel(
            channel,
            self.tx_power_dbm.unwrap_or_else(|| self.server.tx_power()),
        );
        DirectRadioConfig {
            enabled,
            channel,
            pan_id,
            short_addr: COORD_SHORT_ADDR,
            ext_addr,
            tx_power_dbm,
            rx_on_when_idle: enabled,
            energy_scan_mask: self
                .pending_ed_scan
                .as_ref()
                .map(|scan| scan.scan_channels_mask),
            energy_scan_period_ms: self
                .pending_ed_scan
                .as_ref()
                .map_or(0, |scan| scan.period_ms),
        }
    }

    /// Feed one decoded Spinel `IID 1` frame received from the MultiPAN RCP (MG24).
    ///
    /// Auto-detects OpenThread `StreamRaw` RX metadata (`u16 LE len || psdu || meta`)
    /// vs bare PSDU, handles unsolicited MG24 `STATUS_RESET_*` (`112..=120`) by
    /// automatically re-emitting radio init frames, dispatches in a single decryption
    /// pass into [`ZigbeeHost::handle_mac_psdu_rx_raw`], flushes immediate Spinel
    /// replies into `spinel_tx`, and translates [`HostEvent`]s into ZNP `AREQ` indications.
    #[cfg(feature = "radio-spinel")]
    pub fn feed_spinel_frame(
        &mut self,
        frame: &[u8],
        now_us: u64,
    ) -> Result<Option<HostEvent>, HostError> {
        self.last_tick_us = self.last_tick_us.max(now_us);
        if self.host.is_none() {
            if let Ok(sp) = decode_spinel_frame(frame) {
                if sp.header.iid == Iid::Zigbee
                    && sp.cmd == SpinelCmd::PropValueIs
                    && sp.prop == Some(SpinelProp::RadioCaps)
                {
                    if let Ok((caps, _)) = decode_uint21(sp.payload) {
                        self.rcp_supports_energy_scan = (caps & RADIO_CAPS_ENERGY_SCAN) != 0;
                    }
                }
            }
            return Ok(None);
        }

        let sp = decode_spinel_frame(frame)?;
        if sp.header.iid != Iid::Zigbee {
            return Err(HostError::WrongIid(sp.header.iid));
        }

        // Fast-path StreamRaw RX (majority of radio traffic); handle control properties
        // (unsolicited MG24 reset, Spinel TX completion status, clamped TX power) out-of-line.
        if sp.prop != Some(SpinelProp::StreamRaw) {
            return Ok(Some(self.handle_spinel_control_frame(&sp, now_us)));
        }

        // Auto-detect OpenThread StreamRaw RX framing (`u16 LE len || psdu || meta`)
        // vs bare PSDU without copying or re-encoding.
        let (psdu, rx_lqi_opt, rx_rssi, verify_fcs): (&[u8], Option<u8>, Option<i8>, bool) =
            if sp.cmd == SpinelCmd::PropValueIs {
                match decode_stream_raw_rx(sp.payload) {
                    Ok((p, meta)) if p.len() >= 3 && p.len() <= MAX_PSDU_LEN => {
                        if (meta.flags & (SPINEL_MD_FLAG_TX | SPINEL_MD_FLAG_BAD_FCS)) != 0
                            || meta.rx_error != 0
                        {
                            return Ok(None);
                        }
                        let derived_lqi = rssi_to_zigbee_lqi(meta.rssi, meta.lqi);
                        let rssi_opt = (!matches!(meta.rssi, i8::MIN | 127)).then_some(meta.rssi);
                        // Stock Silicon Labs OpenThread RCP and `open-multipan` validate CRC-16
                        // in hardware (`SPINEL_MD_FLAG_BAD_FCS == 0`) and may leave `0x0000` or
                        // stale bytes in the trailing 2-byte FCS slot.
                        (p, Some(derived_lqi), rssi_opt, false)
                    }
                    _ => (sp.payload, None, None, true),
                }
            } else {
                (sp.payload, None, None, true)
            };

        self.process_rx_psdu(psdu, rx_lqi_opt, rx_rssi, verify_fcs, now_us)
    }

    /// No-op stub when `radio-spinel` is disabled (radio-direct builds).
    #[cfg(not(feature = "radio-spinel"))]
    pub fn feed_spinel_frame(
        &mut self,
        _frame: &[u8],
        now_us: u64,
    ) -> Result<Option<HostEvent>, HostError> {
        self.last_tick_us = self.last_tick_us.max(now_us);
        Ok(None)
    }

    #[cfg(feature = "radio-spinel")]
    #[inline(never)]
    fn handle_spinel_control_frame(&mut self, sp: &SpinelFrame<'_>, now_us: u64) -> HostEvent {
        if sp.cmd == SpinelCmd::PropValueIs {
            if sp.prop == Some(SpinelProp::LastStatus) {
                if let Ok((status, _)) = decode_uint21(sp.payload) {
                    if (SPINEL_STATUS_RESET_MIN..=SPINEL_STATUS_RESET_MAX).contains(&status) {
                        self.emit_radio_recovery_frames();
                        return HostEvent::SpinelControl {
                            cmd: sp.cmd,
                            prop: sp.prop,
                        };
                    }
                    if sp.header.tid != 0
                        && (!self.use_ot_stream_raw_meta
                            || sp.payload.len() >= 2
                            || status != SPINEL_STATUS_OK)
                    {
                        self.handle_spinel_tx_status(sp.header.tid, status, now_us);
                    } else if sp.header.tid == 0
                        && sp.payload.len() == 1
                        && matches!(status, 2 | 3 | 4 | 6 | SPINEL_STATUS_PROP_NOT_FOUND)
                        && self.pending_ed_scan.is_some()
                    {
                        self.finish_pending_ed_scan(0x84);
                    }
                }
            } else if sp.prop == Some(SpinelProp::PhyChan) {
                if let [actual_ch] = *sp.payload {
                    if (11..=26).contains(&actual_ch) {
                        self.observed_phy_channel = Some(actual_ch);
                        let desired_ch = self
                            .server
                            .interpan_channel()
                            .or_else(|| self.host.as_ref().map(|h| h.config().channel));
                        if let Some(desired) = desired_ch {
                            if actual_ch == desired {
                                self.reset_phy_channel_sync();
                            } else if self.phy_channel_sync_retry_at_us.is_none()
                                && self.phy_channel_sync_attempts < PHY_CHANNEL_SYNC_MAX_ATTEMPTS
                            {
                                self.phy_channel_sync_retry_at_us = Some(
                                    now_us.saturating_add(PHY_CHANNEL_SYNC_RETRY_INTERVAL_US),
                                );
                            }
                        }
                    }
                }
            } else if sp.prop == Some(SpinelProp::PhyTxPower) {
                // Update ZnpServer's cached TX power when MG24 reports its clamped dBm value.
                // Preserve any higher user-requested power in `self.tx_power_dbm` (and avoid
                // overwriting ZnpServer during a pending Ch 26 -> non-26 switch) whenever the
                // active or last-observed PHY channel is Ch 26 so leaving Ch 26 restores power.
                if let Some(&raw_dbm) = sp.payload.first() {
                    let dbm = raw_dbm as i8;
                    let off_ch26 =
                        self.active_channel() != 26 && self.observed_phy_channel != Some(26);
                    if off_ch26
                        || self
                            .tx_power_dbm
                            .is_none_or(|req| req <= CH26_MAX_TX_POWER_DBM)
                    {
                        self.tx_power_dbm = Some(dbm);
                    }
                    if off_ch26 || self.active_channel() == 26 {
                        self.server.set_tx_power(dbm);
                    }
                }
            } else if sp.prop == Some(SpinelProp::RadioCaps) {
                if let Ok((caps, _)) = decode_uint21(sp.payload) {
                    self.rcp_supports_energy_scan = (caps & RADIO_CAPS_ENERGY_SCAN) != 0;
                }
            } else if sp.prop.map(SpinelProp::to_u32) == Some(SPINEL_PROP_MAC_ENERGY_SCAN_RESULT) {
                if sp.payload.len() >= 2 {
                    let ch = sp.payload[0];
                    let rssi_dbm = sp.payload[1] as i8;
                    if (11..=26).contains(&ch) {
                        if let Some(scan) = self.pending_ed_scan.as_mut() {
                            let ed = ((i32::from(rssi_dbm.clamp(-90, -15)) + 90) * 255 / 75) as u8;
                            scan.ed_values[usize::from(ch - 11)] = ed;
                            scan.received_mask |= 1u32 << ch;
                        }
                    }
                }
            } else if sp.prop == Some(SpinelProp::MacScanState)
                && sp.payload.first() == Some(&SPINEL_SCAN_STATE_IDLE)
                && self.pending_ed_scan.is_some()
            {
                self.finish_pending_ed_scan(ZnpStatus::Success.as_u8());
            }
        }
        HostEvent::SpinelControl {
            cmd: sp.cmd,
            prop: sp.prop,
        }
    }

    /// Emit Spinel RCP radio initialization frames in the exact order compatible with
    /// both stock OpenThread RCP (`IID 0`, where `PhyEnabled(1)` must precede `PhyChan`,
    /// `MacRxOnWhenIdle(1)` keeps RX active after TX, and `MacRawStreamEnabled(1)` is
    /// enabled last so raw RX frames do not interleave during radio config) and
    /// `open-multipan` (`IID 1`):
    /// `PhyEnabled(1)` -> `PanId` / `Saddr` / `Laddr` / `MaxChildren` / `SrcMatch*` ->
    /// `PhyChan` -> `PhyTxPower` -> `MacRxOnWhenIdle(1)` -> `MacRawStreamEnabled(1)` ->
    /// `RadioCaps` get.
    #[cfg(feature = "radio-spinel")]
    #[cold]
    #[inline(never)]
    pub(super) fn push_rcp_init_sequence(
        &mut self,
        init_frames: Vec<Vec<u8>>,
        src_match_frames: Vec<Vec<u8>>,
    ) {
        self.push_spinel_set(SpinelProp::PhyEnabled, &[1]);
        let mut phy_chan_frames: Vec<Vec<u8>> = Vec::new();
        for f in init_frames {
            if decode_spinel_frame(&f).ok().and_then(|sp| sp.prop) == Some(SpinelProp::PhyChan) {
                phy_chan_frames.push(f);
            } else {
                self.push_spinel_tx(&f);
            }
        }
        for f in src_match_frames {
            self.push_spinel_tx(&f);
        }
        let active_ch = self.active_channel();
        if active_ch == 26 {
            // FCC 15.247: lower TX power to <= 0 dBm before tuning onto Channel 26.
            let effective = effective_tx_power_for_channel(26, self.tx_power_dbm.unwrap_or(0));
            self.server.set_tx_power(effective);
            self.push_spinel_set(SpinelProp::PhyTxPower, &[effective as u8]);
            for f in phy_chan_frames {
                self.push_spinel_tx(&f);
            }
        } else {
            for f in phy_chan_frames {
                self.push_spinel_tx(&f);
            }
            if let Some(dbm) = self.tx_power_dbm {
                self.push_spinel_set(SpinelProp::PhyTxPower, &[dbm as u8]);
            }
        }
        self.push_spinel_set(SpinelProp::MacRxOnWhenIdle, &[1]);
        self.push_spinel_set(SpinelProp::MacRawStreamEnabled, &[1]);
        self.push_spinel_get(SpinelProp::RadioCaps);
    }

    #[cfg(feature = "radio-spinel")]
    #[cold]
    #[inline(never)]
    fn emit_radio_recovery_frames(&mut self) {
        self.spinel_tx.clear();
        let (init_frames, src_match_frames) = match self.host.as_mut() {
            Some(host) => (host.init_spinel_frames(), host.recovery_src_match_frames()),
            None => return,
        };
        // Drain in-flight Spinel TX confirms and pending non-ACK
        // confirms with MacChannelAccessFailure so Z2M never stalls after an RCP reset.
        let drained_spinel = core::mem::take(&mut self.pending_spinel_tx);
        for entry in drained_spinel {
            if let Some((ep, trans_id)) = entry.af_confirm {
                self.push_af_data_confirm(ZnpStatus::MacChannelAccessFailure.as_u8(), ep, trans_id);
            }
        }
        let drained_non_ack = core::mem::take(&mut self.pending_non_ack_af_confirms);
        for entry in drained_non_ack {
            self.push_af_data_confirm(
                ZnpStatus::MacChannelAccessFailure.as_u8(),
                entry.src_endpoint,
                entry.trans_id,
            );
        }
        self.server.clear_interpan_channel();
        self.interpan_set_at_us = None;
        self.observed_phy_channel = None;
        self.reset_phy_channel_sync();
        if self.pending_ed_scan.is_some() {
            self.finish_pending_ed_scan(0x84);
        }
        self.push_rcp_init_sequence(init_frames, src_match_frames);
    }

    pub(super) fn push_spinel_tx(&mut self, frame: &[u8]) {
        let ch = self.active_channel();
        push_spinel_tx_with_channel_into(
            &mut self.spinel_tx,
            self.use_ot_stream_raw_meta,
            ch,
            0,
            false,
            frame,
        );
    }

    pub(crate) fn flush_host_spinel(&mut self, now_us: u64) -> bool {
        let interpan_off_channel = self
            .server
            .interpan_channel()
            .is_some_and(|ch| self.host.as_ref().is_none_or(|h| ch != h.config().channel));
        if interpan_off_channel {
            return false;
        }
        #[cfg(feature = "radio-direct")]
        let direct_track = self.direct_radio_track_tx && !self.use_ot_stream_raw_meta;
        #[cfg(not(feature = "radio-direct"))]
        let direct_track = false;
        let mut evicted_confirms = Vec::new();
        flush_host_spinel_into(
            self.host.as_deref_mut(),
            &mut self.spinel_tx,
            &mut evicted_confirms,
            &mut self.pending_spinel_tx,
            &mut self.pending_non_ack_af_confirms,
            self.use_ot_stream_raw_meta,
            direct_track,
            now_us,
        );
        for (status, ep, trans_id) in evicted_confirms {
            self.push_af_data_confirm(status, ep, trans_id);
        }
        self.drain_aps_tx_failures_to_af_confirms();
        true
    }

    fn handle_spinel_tx_status(&mut self, tid: u8, status: u32, now_us: u64) {
        if !(1..=15).contains(&tid) {
            return;
        }
        let Some(pos) = self.pending_spinel_tx.iter().position(|e| e.tid == tid) else {
            return;
        };
        let entry = self.pending_spinel_tx.swap_remove(pos);
        let znp_status = match status {
            SPINEL_STATUS_OK => ZnpStatus::Success,
            SPINEL_STATUS_NO_ACK => ZnpStatus::MacNoAck,
            SPINEL_STATUS_BUSY | SPINEL_STATUS_DROPPED | SPINEL_STATUS_CCA_FAILURE => {
                ZnpStatus::MacChannelAccessFailure
            }
            _ => ZnpStatus::Failure,
        };
        if let Some((ep, trans_id)) = entry.af_confirm {
            self.push_af_data_confirm(znp_status.as_u8(), ep, trans_id);
        }
        if status == SPINEL_STATUS_NO_ACK {
            if let Some(dst_addr) = entry.unicast_dst {
                if let Some(host) = self.host.as_deref_mut() {
                    host.handle_mac_no_ack_for_dst(dst_addr, now_us);
                    if entry.af_confirm.is_none() {
                        if let Some(ctr) = entry.aps_counter {
                            host.accelerate_in_flight_retry(dst_addr, ctr, 40_000, false, now_us);
                        }
                    }
                }
            }
        } else if matches!(
            status,
            SPINEL_STATUS_CCA_FAILURE | SPINEL_STATUS_DROPPED | SPINEL_STATUS_BUSY
        ) && entry.af_confirm.is_none()
        {
            if let (Some(dst_addr), Some(ctr)) = (entry.unicast_dst, entry.aps_counter) {
                if let Some(host) = self.host.as_deref_mut() {
                    host.accelerate_in_flight_retry(dst_addr, ctr, 35_000, true, now_us);
                }
            }
        }
        if !self.check_or_retry_fc_persist_blocked(now_us) {
            self.flush_host_spinel(now_us);
        }
    }

    #[inline]
    pub(super) fn expire_pending_spinel_tx(&mut self, now_us: u64) {
        if !self.pending_spinel_tx.is_empty() {
            let mut i = 0;
            while i < self.pending_spinel_tx.len() {
                let entry = self.pending_spinel_tx[i];
                if now_us.saturating_sub(entry.enqueued_at_us) >= SPINEL_TX_CONFIRM_TIMEOUT_US {
                    self.pending_spinel_tx.swap_remove(i);
                    if let Some((ep, trans_id)) = entry.af_confirm {
                        self.push_af_data_confirm(
                            ZnpStatus::MacChannelAccessFailure.as_u8(),
                            ep,
                            trans_id,
                        );
                    }
                } else {
                    i += 1;
                }
            }
        }
        if !self.pending_non_ack_af_confirms.is_empty() {
            let mut j = 0;
            while j < self.pending_non_ack_af_confirms.len() {
                let entry = self.pending_non_ack_af_confirms[j];
                if now_us.saturating_sub(entry.enqueued_at_us) >= PENDING_AF_CONFIRM_TIMEOUT_US {
                    self.pending_non_ack_af_confirms.swap_remove(j);
                    self.push_af_data_confirm(
                        ZnpStatus::MacChannelAccessFailure.as_u8(),
                        entry.src_endpoint,
                        entry.trans_id,
                    );
                } else {
                    j += 1;
                }
            }
        }
    }

    pub(super) fn resolve_pending_af_confirms(
        &mut self,
        dst_addr: u16,
        aps_counter: u8,
        status: u8,
    ) {
        if self.pending_af_confirms.is_empty() {
            return;
        }
        let mut i = 0;
        while i < self.pending_af_confirms.len() {
            let entry = self.pending_af_confirms[i];
            if entry.dst_addr == dst_addr && entry.aps_counter == aps_counter {
                self.pending_af_confirms.swap_remove(i);
                self.push_af_data_confirm(status, entry.src_endpoint, entry.trans_id);
            } else {
                i += 1;
            }
        }
    }

    pub(super) fn drain_canceled_aps_confirms_to_af_confirms(&mut self) {
        let (canceled, expired_indirect) = match self.host.as_mut() {
            Some(host) => (
                host.take_canceled_tx_confirms(),
                host.drain_expired_indirect_tx_confirms(),
            ),
            None => return,
        };
        for confirm in canceled {
            let status = if confirm.is_superseded {
                ZnpStatus::Success.as_u8()
            } else {
                ZnpStatus::Failure.as_u8()
            };
            if confirm.is_ack {
                self.resolve_pending_af_confirms(confirm.dst_addr, confirm.aps_counter, status);
            } else {
                while let Some((ep, trans_id)) = take_non_ack_af_confirm(
                    &mut self.pending_non_ack_af_confirms,
                    confirm.is_broadcast,
                    confirm.dst_addr,
                    confirm.aps_counter,
                ) {
                    self.push_af_data_confirm(status, ep, trans_id);
                }
            }
        }
        for (dst_addr, aps_counter) in expired_indirect {
            let status = ZnpStatus::MacTransactionExpired.as_u8();
            self.resolve_pending_af_confirms(dst_addr, aps_counter, status);
            while let Some((ep, trans_id)) = take_non_ack_af_confirm(
                &mut self.pending_non_ack_af_confirms,
                false,
                dst_addr,
                aps_counter,
            ) {
                self.push_af_data_confirm(status, ep, trans_id);
            }
        }
    }

    #[inline]
    pub(super) fn refresh_pending_af_confirms(
        &mut self,
        dst_addr: u16,
        aps_counter: u8,
        now_us: u64,
    ) {
        for entry in &mut self.pending_af_confirms {
            if entry.dst_addr == dst_addr && entry.aps_counter == aps_counter {
                entry.enqueued_at_us = now_us;
            }
        }
    }

    #[inline]
    pub(super) fn expire_pending_af_confirms(&mut self, now_us: u64) {
        if self.pending_af_confirms.is_empty() {
            return;
        }
        let mut i = 0;
        while i < self.pending_af_confirms.len() {
            let entry = self.pending_af_confirms[i];
            if now_us.saturating_sub(entry.enqueued_at_us) >= PENDING_AF_CONFIRM_TIMEOUT_US {
                self.pending_af_confirms.swap_remove(i);
                if let Some(host) = self.host.as_mut() {
                    host.cancel_in_flight_unicast(entry.dst_addr, entry.aps_counter);
                }
                self.push_af_data_confirm(
                    ZnpStatus::ApsNoAck.as_u8(),
                    entry.src_endpoint,
                    entry.trans_id,
                );
            } else {
                i += 1;
            }
        }
    }

    pub(super) fn drain_aps_tx_failures_only(&mut self) {
        let failures = match self.host.as_mut() {
            Some(host) => host.drain_aps_tx_failures(),
            None => return,
        };
        for (dst_addr, aps_counter) in failures {
            self.resolve_pending_af_confirms(dst_addr, aps_counter, ZnpStatus::ApsNoAck.as_u8());
        }
    }

    pub(super) fn drain_aps_tx_failures_to_af_confirms(&mut self) {
        self.drain_canceled_aps_confirms_to_af_confirms();
        self.drain_aps_tx_failures_only();
    }

    #[cfg(feature = "radio-spinel")]
    pub(crate) fn push_spinel_set(&mut self, prop: SpinelProp, payload: &[u8]) {
        // Use TID = 0 for control property sets so they never collide with in-flight
        // StreamRaw TX-done TIDs (1..=15).
        let frame = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueSet,
            prop: Some(prop),
            payload,
        };
        self.spinel_tx.push_with(payload.len() + 6, |out| {
            encode_spinel_frame(&frame, out).ok()
        });
    }

    #[cfg(feature = "radio-spinel")]
    pub(crate) fn push_spinel_get(&mut self, prop: SpinelProp) {
        // Use TID = 0 so control property gets never collide with in-flight StreamRaw TX TIDs.
        let frame = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueGet,
            prop: Some(prop),
            payload: &[],
        };
        self.spinel_tx
            .push_with(6, |out| encode_spinel_frame(&frame, out).ok());
    }

    #[cfg(feature = "radio-spinel")]
    pub(super) fn push_spinel_soft_reset_iid(&mut self) {
        let frame = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::SoftResetIid,
            prop: None,
            payload: &[],
        };
        self.spinel_tx
            .push_with(4, |out| encode_spinel_frame(&frame, out).ok());
    }
}

pub(crate) fn occupied_tid_mask(pending_spinel_tx: &[PendingSpinelTxConfirm]) -> u16 {
    let mut mask = 0u16;
    for entry in pending_spinel_tx {
        if (1..=15).contains(&entry.tid) {
            mask |= 1u16 << entry.tid;
        }
    }
    mask
}

pub(crate) fn record_pending_spinel_tx_into(
    pending_spinel_tx: &mut Vec<PendingSpinelTxConfirm>,
    evicted_confirms: &mut Vec<(u8, u8, u8)>,
    entry: PendingSpinelTxConfirm,
) -> Option<u8> {
    if !(1..=15).contains(&entry.tid) {
        return None;
    }
    if let Some(pos) = pending_spinel_tx.iter().position(|e| e.tid == entry.tid) {
        let prev = pending_spinel_tx[pos];
        pending_spinel_tx[pos] = entry;
        if let Some((ep, trans_id)) = prev.af_confirm {
            evicted_confirms.push((ZnpStatus::MacChannelAccessFailure.as_u8(), ep, trans_id));
        }
        None
    } else {
        let evicted_tid = if pending_spinel_tx.len() >= 15 {
            let prev = pending_spinel_tx.remove(0);
            if let Some((ep, trans_id)) = prev.af_confirm {
                evicted_confirms.push((ZnpStatus::MacChannelAccessFailure.as_u8(), ep, trans_id));
            }
            Some(prev.tid)
        } else {
            None
        };
        pending_spinel_tx.push(entry);
        evicted_tid
    }
}

pub(crate) fn push_pending_non_ack_af_confirm(
    pending: &mut Vec<PendingNonAckAfConfirm>,
    evicted_confirms: &mut Vec<(u8, u8, u8)>,
    entry: PendingNonAckAfConfirm,
) {
    if let Some(pos) = pending.iter().position(|e| {
        e.is_broadcast == entry.is_broadcast
            && e.dst_addr == entry.dst_addr
            && e.aps_counter == entry.aps_counter
    }) {
        let prev = pending[pos];
        pending[pos] = entry;
        evicted_confirms.push((ZnpStatus::Success.as_u8(), prev.src_endpoint, prev.trans_id));
        return;
    }
    if pending.len() >= 64 {
        let evicted = pending.remove(0);
        evicted_confirms.push((
            ZnpStatus::BufferFull.as_u8(),
            evicted.src_endpoint,
            evicted.trans_id,
        ));
    }
    pending.push(entry);
}

fn take_non_ack_af_confirm(
    pending: &mut Vec<PendingNonAckAfConfirm>,
    is_broadcast: bool,
    dst_addr: u16,
    aps_counter: u8,
) -> Option<(u8, u8)> {
    let pos = pending.iter().position(|e| {
        e.is_broadcast == is_broadcast && e.dst_addr == dst_addr && e.aps_counter == aps_counter
    })?;
    let entry = pending.swap_remove(pos);
    Some((entry.src_endpoint, entry.trans_id))
}

#[inline]
fn alloc_free_tid(hdr_tid: u8, occupied_tids: u16) -> u8 {
    let mut t = hdr_tid;
    if t == 0 || (occupied_tids & (1u16 << t)) != 0 {
        let free = !occupied_tids & 0xFFFEu16;
        if free != 0 {
            let start = if (1..=15).contains(&t) { t } else { 1 };
            let above = free & !((1u16 << start) - 1);
            t = if above != 0 {
                above.trailing_zeros() as u8
            } else {
                free.trailing_zeros() as u8
            };
        } else if t == 0 {
            t = 1;
        }
    }
    t
}

pub(crate) fn push_spinel_tx_with_channel_into(
    spinel_tx: &mut FrameQueue,
    use_ot_stream_raw_meta: bool,
    channel: u8,
    occupied_tids: u16,
    track_tid: bool,
    frame: &[u8],
) -> Option<u8> {
    #[cfg(not(feature = "radio-spinel"))]
    let _ = (use_ot_stream_raw_meta, channel);
    #[cfg(feature = "radio-spinel")]
    if use_ot_stream_raw_meta {
        const CMD_SET: u8 = SpinelCmd::PropValueSet as u8;
        const PROP_RAW: u8 = SpinelProp::StreamRaw.to_u32() as u8;
        const _: () = assert!(
            SpinelCmd::PropValueSet.to_u32() < 0x80 && SpinelProp::StreamRaw.to_u32() < 0x80
        );
        // Fast path: canonical single-byte uint21 `[hdr(0x80..0xBF), 0x03, 0x71, psdu...]`
        // avoids full Spinel varint decoding on every outbound radio frame.
        let parsed = if frame.len() >= 3
            && (frame[0] & 0xC0) == 0x80
            && frame[1] == CMD_SET
            && frame[2] == PROP_RAW
        {
            Some((frame[0] & 0x0F, &frame[3..]))
        } else {
            decode_spinel_frame(frame).ok().and_then(|sp| {
                (sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::StreamRaw))
                    .then_some((sp.header.tid, sp.payload))
            })
        };
        if let Some((hdr_tid, psdu)) = parsed {
            if psdu.len() <= MAX_PSDU_LEN {
                // Fire-and-forget frames stamp TID = 0 per Spinel
                // §2.1.3 / §3.1 so they never solicit unsolicited TX-done notifications or
                // collide with tracked TIDs 1..=15.
                let tid = if !track_tid {
                    0
                } else {
                    alloc_free_tid(hdr_tid, occupied_tids)
                };
                let ack_req = psdu.first().is_some_and(|b| (b & (1 << 5)) != 0);
                // Emit full 16-byte OpenThread StreamRaw TX metadata with a valid channel
                // (11..=26) and explicit Zigbee retry count (3 for unicast, 0 for broadcast)
                // so Stock OT RCP 2.7.2.0 never defaults to Thread 1.2's 15 MAC retries.
                // Guard fallback is strictly unreachable for valid configured/restored channels.
                let ch = if (11..=26).contains(&channel) {
                    channel
                } else {
                    zigbee_znp::server::DEFAULT_CHANNEL
                };
                spinel_tx.push_spinel_stream_raw(
                    SpinelHeader::new(Iid::Zigbee, tid).to_byte(),
                    CMD_SET,
                    PROP_RAW,
                    psdu,
                    ch,
                    ack_req,
                );
                return (tid != 0).then_some(tid);
            }
        }
    }
    if let Some((&first, rest)) = frame.split_first() {
        if track_tid {
            let tid = alloc_free_tid(first & 0x0F, occupied_tids);
            spinel_tx.push_spinel_masked((first & 0xF0) | (tid & 0x0F), rest);
            return (tid != 0).then_some(tid);
        }
        spinel_tx.push_spinel_masked(first & 0xF0, rest);
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn flush_host_spinel_into(
    host: Option<&mut ZigbeeHost>,
    spinel_tx: &mut FrameQueue,
    evicted_confirms: &mut Vec<(u8, u8, u8)>,
    pending_spinel_tx: &mut Vec<PendingSpinelTxConfirm>,
    pending_non_ack_af_confirms: &mut Vec<PendingNonAckAfConfirm>,
    use_ot_stream_raw_meta: bool,
    direct_radio_track_tx: bool,
    now_us: u64,
) {
    let Some(host) = host else {
        return;
    };
    let channel = host.config().channel;
    let burst_cap = if use_ot_stream_raw_meta {
        MAX_SPINEL_TX_BURST
    } else {
        usize::MAX
    };
    let track_tx_status = use_ot_stream_raw_meta || direct_radio_track_tx;
    // Pause tracked StormShaper emission when fewer than 2
    // Spinel TIDs (out of 1..=15) remain free so a 2-frame StormShaper tick (1 broadcast + 1
    // unicast) always has >= 2 free TIDs instead of wrapping/evicting, while still draining
    // fire-and-forget (`TID = 0`) immediate replies.
    let allow_shaper = !track_tx_status || pending_spinel_tx.len() <= 13;
    let mut occupied = if track_tx_status {
        occupied_tid_mask(pending_spinel_tx)
    } else {
        0
    };
    host.tick_with_burst_cap_and_shaper_meta(now_us, burst_cap, allow_shaper, |frame, meta| {
        let (track_tid, non_ack_confirm) = if track_tx_status {
            match meta {
                SpinelTxMeta::InFlightUnicast { .. } => (true, None),
                SpinelTxMeta::UnicastNoAck {
                    dst_addr,
                    aps_counter,
                } => {
                    let af_confirm = take_non_ack_af_confirm(
                        pending_non_ack_af_confirms,
                        false,
                        dst_addr,
                        aps_counter,
                    );
                    (true, af_confirm)
                }
                SpinelTxMeta::Broadcast { aps_counter } => {
                    let af_confirm = aps_counter.and_then(|cnt| {
                        take_non_ack_af_confirm(pending_non_ack_af_confirms, true, 0, cnt)
                    });
                    (af_confirm.is_some(), af_confirm)
                }
                SpinelTxMeta::Other => (false, None),
            }
        } else {
            match meta {
                SpinelTxMeta::UnicastNoAck {
                    dst_addr,
                    aps_counter,
                } => {
                    if let Some((ep, trans_id)) = take_non_ack_af_confirm(
                        pending_non_ack_af_confirms,
                        false,
                        dst_addr,
                        aps_counter,
                    ) {
                        evicted_confirms.push((ZnpStatus::Success.as_u8(), ep, trans_id));
                    }
                }
                SpinelTxMeta::Broadcast { aps_counter } => {
                    if let Some((ep, trans_id)) = aps_counter.and_then(|cnt| {
                        take_non_ack_af_confirm(pending_non_ack_af_confirms, true, 0, cnt)
                    }) {
                        evicted_confirms.push((ZnpStatus::Success.as_u8(), ep, trans_id));
                    }
                }
                SpinelTxMeta::InFlightUnicast { .. } | SpinelTxMeta::Other => {}
            }
            (false, None)
        };
        let emitted_tid = push_spinel_tx_with_channel_into(
            spinel_tx,
            use_ot_stream_raw_meta,
            channel,
            occupied,
            track_tid,
            frame,
        );
        if track_tx_status {
            if let Some(tid) = emitted_tid {
                let pending_entry = match meta {
                    SpinelTxMeta::InFlightUnicast {
                        dst_addr,
                        aps_counter,
                    } => Some(PendingSpinelTxConfirm {
                        enqueued_at_us: now_us,
                        unicast_dst: Some(dst_addr),
                        af_confirm: None,
                        aps_counter: Some(aps_counter),
                        tid,
                    }),
                    SpinelTxMeta::UnicastNoAck { dst_addr, .. } => Some(PendingSpinelTxConfirm {
                        enqueued_at_us: now_us,
                        unicast_dst: Some(dst_addr),
                        af_confirm: non_ack_confirm,
                        aps_counter: None,
                        tid,
                    }),
                    SpinelTxMeta::Broadcast { .. } if non_ack_confirm.is_some() => {
                        Some(PendingSpinelTxConfirm {
                            enqueued_at_us: now_us,
                            unicast_dst: None,
                            af_confirm: non_ack_confirm,
                            aps_counter: None,
                            tid,
                        })
                    }
                    SpinelTxMeta::Broadcast { .. } | SpinelTxMeta::Other => None,
                };
                if let Some(entry) = pending_entry {
                    if let Some(evicted_tid) =
                        record_pending_spinel_tx_into(pending_spinel_tx, evicted_confirms, entry)
                    {
                        if (1..=15).contains(&evicted_tid) {
                            occupied &= !(1u16 << evicted_tid);
                        }
                    }
                    occupied |= 1u16 << tid;
                }
            }
        }
    });
}

#[cfg(all(test, feature = "radio-spinel"))]
mod ed_scan_tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use ieee802154_core::spinel::{
        decode_spinel_frame, encode_spinel_frame, encode_uint21, Iid, SpinelCmd, SpinelFrame,
        SpinelHeader, SpinelProp, RADIO_CAPS_ENERGY_SCAN,
    };
    use zigbee_znp::{
        zdo_cmd, AfDataRequestExt, AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtFrame,
        MtFrameDecoder, MtSubsys, ZdoMsgCbIncoming, ZdoMsgCbRegisterReq, ZnpStatus,
    };

    use super::{SPINEL_PROP_MAC_ENERGY_SCAN_RESULT, SPINEL_SCAN_STATE_IDLE};
    use crate::ZigbeeNcp;

    fn decode_znp_frames(raw_frames: Vec<Vec<u8>>) -> Vec<MtFrame> {
        let mut dec = MtFrameDecoder::new();
        let mut out = Vec::new();
        for raw in raw_frames {
            for b in raw {
                if let Some(f) = dec.push_byte(b) {
                    out.push(f);
                }
            }
        }
        out
    }

    fn encode_spinel(prop: SpinelProp, payload: &[u8]) -> Vec<u8> {
        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(prop),
            payload,
        };
        let mut buf = [0u8; 32];
        let n = encode_spinel_frame(&sp, &mut buf).unwrap();
        buf[..n].to_vec()
    }

    fn formed_ncp() -> ZigbeeNcp<InMemoryNvStore> {
        let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), 0x0012_4B00_24A0_1122, None);
        // Form network (BDB mode 0x04 = Network Formation)
        ncp.feed_znp_bytes(
            &AppCnfBdbStartCommissioningReq { mode: 0x04 }
                .to_frame()
                .encode(),
            1_000,
        );
        // Register wildcard ZDO callback (0xFFFF) as zigpy-znp does
        ncp.feed_znp_bytes(
            &ZdoMsgCbRegisterReq { cluster_id: 0xFFFF }
                .to_frame()
                .encode(),
            2_000,
        );
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
        ncp
    }

    fn send_af_ed_scan(
        ncp: &mut ZigbeeNcp<InMemoryNvStore>,
        seq: u8,
        channel_mask: u32,
        scan_duration: u8,
        now_us: u64,
    ) {
        let mut data = vec![seq];
        data.extend_from_slice(&channel_mask.to_le_bytes());
        data.push(scan_duration);
        data.push(1); // scan_count
        let req = AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: [0u8; 8],
            dst_endpoint: 0,
            dst_pan_id: 0,
            src_endpoint: 0,
            cluster_id: 0x0038,
            trans_id: 1,
            options: 0,
            radius: 30,
            data,
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), now_us);
    }

    #[test]
    fn ed_scan_without_radio_caps_returns_immediate_0x84_fallback() {
        let mut ncp = formed_ncp();
        assert!(!ncp.rcp_supports_energy_scan());

        // Advertise RadioCaps WITHOUT RADIO_CAPS_ENERGY_SCAN (bit 0 only).
        let mut caps_buf = [0u8; 4];
        let caps_len = encode_uint21(0x01, &mut caps_buf).unwrap();
        ncp.feed_spinel_frame(
            &encode_spinel(SpinelProp::RadioCaps, &caps_buf[..caps_len]),
            3_000,
        )
        .unwrap();
        assert!(!ncp.rcp_supports_energy_scan());

        let mask = (1u32 << 11) | (1u32 << 15) | (1u32 << 25);
        send_af_ed_scan(&mut ncp, 0x33, mask, 3, 4_000);

        assert!(
            ncp.drain_spinel_tx().is_empty(),
            "must not emit Spinel scan frames without RADIO_CAPS_ENERGY_SCAN"
        );
        let znp = decode_znp_frames(ncp.drain_znp_tx());
        let cb_frame = znp
            .iter()
            .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
            .expect("expected immediate ZDO_MSG_CB_INCOMING fallback");
        let cb = ZdoMsgCbIncoming::decode(&cb_frame.payload).unwrap();
        assert_eq!(cb.cluster_id, 0x8038);
        assert_eq!(cb.seq_num, 0x33);
        assert_eq!(cb.data[0], 0x84);
        assert_eq!(&cb.data[1..5], &mask.to_le_bytes());
        assert_eq!(cb.data[9], 3);
        assert_eq!(&cb.data[10..], &[0, 0, 0]);
    }

    #[test]
    fn ed_scan_with_radio_caps_runs_spinel_scan_and_maps_dbm_to_ed() {
        let mut ncp = formed_ncp();

        // Advertise RADIO_CAPS_ENERGY_SCAN (0x02).
        let mut caps_buf = [0u8; 4];
        let caps_len = encode_uint21(RADIO_CAPS_ENERGY_SCAN, &mut caps_buf).unwrap();
        ncp.feed_spinel_frame(
            &encode_spinel(SpinelProp::RadioCaps, &caps_buf[..caps_len]),
            3_000,
        )
        .unwrap();
        assert!(ncp.rcp_supports_energy_scan());

        let mask = (1u32 << 11) | (1u32 << 15) | (1u32 << 25);
        send_af_ed_scan(&mut ncp, 0x42, mask, 2, 4_000);

        // No ZDO_MSG_CB_INCOMING yet while scan is in progress.
        let znp_mid = decode_znp_frames(ncp.drain_znp_tx());
        assert!(
            !znp_mid
                .iter()
                .any(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING),
            "must wait for Spinel scan completion"
        );

        // Verify exact Spinel commands: MacScanMask, MacScanPeriod, MacScanState = 2.
        let spinel_tx = ncp.drain_spinel_tx();
        assert_eq!(spinel_tx.len(), 3);
        let f0 = decode_spinel_frame(&spinel_tx[0]).unwrap();
        let f1 = decode_spinel_frame(&spinel_tx[1]).unwrap();
        let f2 = decode_spinel_frame(&spinel_tx[2]).unwrap();
        assert_eq!(f0.cmd, SpinelCmd::PropValueSet);
        assert_eq!(f0.prop, Some(SpinelProp::MacScanMask));
        assert_eq!(f0.payload, &[11, 15, 25]);
        assert_eq!(f1.cmd, SpinelCmd::PropValueSet);
        assert_eq!(f1.prop, Some(SpinelProp::MacScanPeriod));
        assert_eq!(f1.payload, &76u16.to_le_bytes()); // 15.36 ms * (2^2 + 1) = 76 ms
        assert_eq!(f2.cmd, SpinelCmd::PropValueSet);
        assert_eq!(f2.prop, Some(SpinelProp::MacScanState));
        assert_eq!(f2.payload, &[2]);

        // Feed per-channel ENERGY_SCAN_RESULT (prop 57) in arbitrary order.
        let ed_prop = SpinelProp::Unknown(SPINEL_PROP_MAC_ENERGY_SCAN_RESULT);
        ncp.feed_spinel_frame(&encode_spinel(ed_prop, &[15, (-60i8) as u8]), 50_000)
            .unwrap();
        ncp.feed_spinel_frame(&encode_spinel(ed_prop, &[11, (-90i8) as u8]), 100_000)
            .unwrap();
        ncp.feed_spinel_frame(&encode_spinel(ed_prop, &[25, (-15i8) as u8]), 150_000)
            .unwrap();

        // Complete scan with MacScanState = IDLE (0).
        ncp.feed_spinel_frame(
            &encode_spinel(SpinelProp::MacScanState, &[SPINEL_SCAN_STATE_IDLE]),
            200_000,
        )
        .unwrap();

        let znp_done = decode_znp_frames(ncp.drain_znp_tx());
        let cb_frame = znp_done
            .iter()
            .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
            .expect("expected ZDO_MSG_CB_INCOMING with real ED results");
        let cb = ZdoMsgCbIncoming::decode(&cb_frame.payload).unwrap();
        assert_eq!(cb.cluster_id, 0x8038);
        assert_eq!(cb.seq_num, 0x42);
        assert_eq!(cb.data[0], ZnpStatus::Success.as_u8());
        assert_eq!(&cb.data[1..5], &mask.to_le_bytes());
        assert_eq!(cb.data[9], 3);
        // -90 dBm -> 0, -60 dBm -> 102, -15 dBm -> 255
        assert_eq!(&cb.data[10..], &[0, 102, 255]);
    }

    #[test]
    fn ed_scan_falls_back_to_0x84_on_spinel_error_and_timeout() {
        let mut ncp = formed_ncp();
        let mut caps_buf = [0u8; 4];
        let caps_len = encode_uint21(RADIO_CAPS_ENERGY_SCAN, &mut caps_buf).unwrap();
        ncp.feed_spinel_frame(
            &encode_spinel(SpinelProp::RadioCaps, &caps_buf[..caps_len]),
            3_000,
        )
        .unwrap();

        // 1. Spinel UNIMPLEMENTED (status 6) on TID=0 aborts immediately with 0x84.
        let mask = 1u32 << 15;
        send_af_ed_scan(&mut ncp, 0x51, mask, 1, 10_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        let mut st_buf = [0u8; 4];
        let st_len = encode_uint21(6, &mut st_buf).unwrap(); // SPINEL_STATUS_UNIMPLEMENTED
        ncp.feed_spinel_frame(
            &encode_spinel(SpinelProp::LastStatus, &st_buf[..st_len]),
            11_000,
        )
        .unwrap();
        let znp_err = decode_znp_frames(ncp.drain_znp_tx());
        let cb_err = ZdoMsgCbIncoming::decode(
            &znp_err
                .iter()
                .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
                .expect("expected 0x84 fallback on LastStatus error")
                .payload,
        )
        .unwrap();
        assert_eq!(cb_err.seq_num, 0x51);
        assert_eq!(cb_err.data[0], 0x84);
        assert_eq!(&cb_err.data[10..], &[0]);

        // 2. Timeout in tick() aborts with 0x84 (1 channel -> 500ms + 500ms = 1_000_000 us).
        send_af_ed_scan(&mut ncp, 0x52, mask, 1, 20_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        ncp.tick(1_020_000);
        let znp_to = decode_znp_frames(ncp.drain_znp_tx());
        let cb_to = ZdoMsgCbIncoming::decode(
            &znp_to
                .iter()
                .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
                .expect("expected 0x84 fallback on ED scan timeout")
                .payload,
        )
        .unwrap();
        assert_eq!(cb_to.seq_num, 0x52);
        assert_eq!(cb_to.data[0], 0x84);
        assert_eq!(&cb_to.data[10..], &[0]);

        // 3. Spinel PROP_NOT_FOUND (status 13) on TID=0 aborts immediately with 0x84 instead of
        // hanging until timeout.
        send_af_ed_scan(&mut ncp, 0x53, mask, 1, 2_000_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
        assert!(ncp.pending_ed_scan.is_some());

        let mut st13_buf = [0u8; 4];
        let st13_len = encode_uint21(super::SPINEL_STATUS_PROP_NOT_FOUND, &mut st13_buf).unwrap();
        ncp.feed_spinel_frame(
            &encode_spinel(SpinelProp::LastStatus, &st13_buf[..st13_len]),
            2_001_000,
        )
        .unwrap();
        assert!(
            ncp.pending_ed_scan.is_none(),
            "LastStatus(13) PROP_NOT_FOUND must abort pending_ed_scan immediately"
        );
        let znp_nf = decode_znp_frames(ncp.drain_znp_tx());
        let cb_nf = ZdoMsgCbIncoming::decode(
            &znp_nf
                .iter()
                .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
                .expect("expected 0x84 fallback on LastStatus(13) PROP_NOT_FOUND")
                .payload,
        )
        .unwrap();
        assert_eq!(cb_nf.seq_num, 0x53);
        assert_eq!(cb_nf.data[0], 0x84);
        assert_eq!(&cb_nf.data[10..], &[0]);
    }

    #[test]
    fn form_network_and_rcp_reset_emit_radio_caps_query() {
        let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), 0x0012_4B00_24A0_1122, None);
        ncp.feed_znp_bytes(
            &AppCnfBdbStartCommissioningReq { mode: 0x04 }
                .to_frame()
                .encode(),
            1_000,
        );
        let form_spinel = ncp.drain_spinel_tx();
        assert!(
            form_spinel.iter().any(|raw| {
                decode_spinel_frame(raw).is_ok_and(|sp| {
                    sp.header.iid == Iid::Zigbee
                        && sp.header.tid == 0
                        && sp.cmd == SpinelCmd::PropValueGet
                        && sp.prop == Some(SpinelProp::RadioCaps)
                        && sp.payload.is_empty()
                })
            }),
            "FormNetwork must emit PropValueGet(RadioCaps) with TID=0"
        );

        // Unsolicited RCP reset (SPINEL_STATUS_RESET_POWER_ON = 112) must also re-query RadioCaps.
        let mut st_buf = [0u8; 4];
        let st_len = encode_uint21(112, &mut st_buf).unwrap();
        ncp.feed_spinel_frame(
            &encode_spinel(SpinelProp::LastStatus, &st_buf[..st_len]),
            5_000,
        )
        .unwrap();
        let reset_spinel = ncp.drain_spinel_tx();
        assert!(
            reset_spinel.iter().any(|raw| {
                decode_spinel_frame(raw).is_ok_and(|sp| {
                    sp.header.iid == Iid::Zigbee
                        && sp.header.tid == 0
                        && sp.cmd == SpinelCmd::PropValueGet
                        && sp.prop == Some(SpinelProp::RadioCaps)
                        && sp.payload.is_empty()
                })
            }),
            "RCP reset recovery must emit PropValueGet(RadioCaps) with TID=0"
        );
    }

    #[test]
    fn rcp_init_and_recovery_emit_phy_enabled_before_phy_chan_and_mac_rx_on_when_idle() {
        let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), 0x0012_4B00_24A0_1122, None);
        // Set a TX power prior to network formation so PhyTxPower is emitted in the init sequence.
        ncp.tx_power_dbm = Some(8);
        ncp.feed_znp_bytes(
            &AppCnfBdbStartCommissioningReq { mode: 0x04 }
                .to_frame()
                .encode(),
            1_000,
        );

        let verify_sequence = |label: &str, raw_frames: Vec<Vec<u8>>| {
            let decoded: Vec<_> = raw_frames
                .iter()
                .map(|r| decode_spinel_frame(r).expect("decode init spinel frame"))
                .collect();
            let props: Vec<SpinelProp> = decoded.iter().filter_map(|f| f.prop).collect();
            let expected = vec![
                SpinelProp::PhyEnabled,
                SpinelProp::Mac154PanId,
                SpinelProp::Mac154Saddr,
                SpinelProp::Mac154Laddr,
                SpinelProp::MaxChildren,
                SpinelProp::MacSrcMatchShortEntries,
                SpinelProp::MacSrcMatchExtEntries,
                SpinelProp::MacSrcMatchEnabled,
                SpinelProp::PhyChan,
                SpinelProp::PhyTxPower,
                SpinelProp::MacRxOnWhenIdle,
                SpinelProp::MacRawStreamEnabled,
                SpinelProp::RadioCaps,
            ];
            assert_eq!(props, expected, "{label}: unexpected Spinel init order");

            assert_eq!(decoded[0].cmd, SpinelCmd::PropValueSet);
            assert_eq!(decoded[0].payload, &[1], "{label}: PhyEnabled must be [1]");
            assert_eq!(decoded[9].payload, &[8], "{label}: PhyTxPower must be [8]");
            assert_eq!(decoded[10].cmd, SpinelCmd::PropValueSet);
            assert_eq!(
                decoded[10].prop.map(SpinelProp::to_u32),
                Some(59),
                "{label}: MacRxOnWhenIdle must be Spinel prop 59"
            );
            assert_eq!(
                decoded[10].payload,
                &[1],
                "{label}: MacRxOnWhenIdle must be [1]"
            );
            assert_eq!(decoded[11].cmd, SpinelCmd::PropValueSet);
            assert_eq!(
                decoded[11].payload,
                &[1],
                "{label}: MacRawStreamEnabled must be [1]"
            );
            assert_eq!(decoded[12].cmd, SpinelCmd::PropValueGet);
        };

        verify_sequence("form_network", ncp.drain_spinel_tx());

        // Unsolicited RCP reset (SPINEL_STATUS_RESET_POWER_ON = 112) must emit the same order.
        let mut st_buf = [0u8; 4];
        let st_len = encode_uint21(112, &mut st_buf).unwrap();
        ncp.feed_spinel_frame(
            &encode_spinel(SpinelProp::LastStatus, &st_buf[..st_len]),
            5_000,
        )
        .unwrap();
        verify_sequence("radio_recovery", ncp.drain_spinel_tx());
    }

    #[test]
    fn hw_crc_zero_fcs_stream_raw_rx_decodes_cleanly_in_spinel_and_direct_radio() {
        use ieee802154_core::frame::{
            build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
        };
        use ieee802154_core::spinel::{
            encode_stream_raw_rx, StreamRawRxMeta, SPINEL_MD_FLAG_BAD_FCS,
        };
        use zigbee_host::HostEvent;

        let mut ncp = formed_ncp();

        // Build a valid IEEE 802.15.4 Beacon Request PSDU, then overwrite its trailing 2-byte
        // FCS with `0x00, 0x00` - matching stock Silicon Labs SL-OPENTHREAD/2.7.2.0 RCP and
        // RAIL hardware-CRC-validated frames that do not populate wire FCS bytes.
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
            seq_num: Some(0x11),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::None,
            aux_security: None,
            header_ies: &[],
            payload: &[0x07], // MAC_CMD_BEACON_REQUEST
        };
        let mut zero_fcs_psdu = [0u8; 32];
        let psdu_len = build_frame(&builder, &mut zero_fcs_psdu).unwrap();
        let zero_fcs = &mut zero_fcs_psdu[..psdu_len];
        zero_fcs[psdu_len - 2] = 0x00;
        zero_fcs[psdu_len - 1] = 0x00;

        // 1. Spinel StreamRaw RX with OpenThread metadata (`BAD_FCS == 0`) must decode cleanly.
        let ok_meta = StreamRawRxMeta {
            rssi: -52,
            noise_floor: -95,
            flags: 0,
            channel: 15,
            lqi: 240,
            timestamp_us: 100_000,
            rx_error: 0,
            ack_key_id: 0,
            ack_frame_counter: 0,
        };
        let mut raw_payload = [0u8; 96];
        let raw_len = encode_stream_raw_rx(zero_fcs, &ok_meta, &mut raw_payload).unwrap();
        let sp_ok = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &raw_payload[..raw_len],
        };
        let mut sp_buf = [0u8; 112];
        let sp_len = encode_spinel_frame(&sp_ok, &mut sp_buf).unwrap();

        let ev = ncp
            .feed_spinel_frame(&sp_buf[..sp_len], 200_000)
            .expect("hardware-CRC Spinel StreamRaw RX with 0x0000 FCS must decode cleanly");
        assert!(
            matches!(ev, Some(HostEvent::BeaconRequestReplied { .. })),
            "expected BeaconRequestReplied from Spinel StreamRaw RX, got {ev:?}"
        );

        // 2. Spinel StreamRaw RX with `SPINEL_MD_FLAG_BAD_FCS` set must still be dropped.
        let bad_meta = StreamRawRxMeta {
            flags: SPINEL_MD_FLAG_BAD_FCS,
            ..ok_meta
        };
        let bad_raw_len = encode_stream_raw_rx(zero_fcs, &bad_meta, &mut raw_payload).unwrap();
        let sp_bad = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &raw_payload[..bad_raw_len],
        };
        let sp_bad_len = encode_spinel_frame(&sp_bad, &mut sp_buf).unwrap();
        assert_eq!(
            ncp.feed_spinel_frame(&sp_buf[..sp_bad_len], 400_000)
                .unwrap(),
            None,
            "SPINEL_MD_FLAG_BAD_FCS must still be rejected"
        );

        // 3. Direct-radio RX (`feed_raw_mac_frame`) with 0x0000 FCS must also decode cleanly.
        #[cfg(feature = "radio-direct")]
        {
            let ev_direct = ncp
                .feed_raw_mac_frame(zero_fcs, -52, 240, 600_000)
                .expect("radio-direct RX with 0x0000 FCS must decode cleanly");
            assert!(
                matches!(ev_direct, Some(HostEvent::BeaconRequestReplied { .. })),
                "expected BeaconRequestReplied from feed_raw_mac_frame, got {ev_direct:?}"
            );
        }
    }

    #[test]
    fn ot_meta_last_status_accepts_two_byte_ok_and_rejects_one_byte_control_ok() {
        let mut ncp = formed_ncp();
        ncp.set_ot_stream_raw_meta(true);

        // Register a pending tracked Spinel TX confirm on TID=5.
        ncp.pending_spinel_tx.push(super::PendingSpinelTxConfirm {
            enqueued_at_us: 100_000,
            unicast_dst: None,
            af_confirm: Some((1, 0x33)),
            aps_counter: None,
            tid: 5,
        });

        let encode_status = |tid: u8, payload: &[u8]| -> Vec<u8> {
            let sp = SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, tid),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::LastStatus),
                payload,
            };
            let mut buf = [0u8; 16];
            let n = encode_spinel_frame(&sp, &mut buf).unwrap();
            buf[..n].to_vec()
        };

        // 1-byte LAST_STATUS(OK) is a control reply and MUST be ignored in OT-meta mode.
        let one_byte_ok = encode_status(5, &[0x00]);
        let _ = ncp.feed_spinel_frame(&one_byte_ok, 110_000).unwrap();
        assert_eq!(
            ncp.pending_spinel_tx.len(),
            1,
            "1-byte LAST_STATUS(OK) must NOT resolve pending StreamRaw TX"
        );
        assert!(ncp.drain_znp_tx().is_empty());

        // 2-byte HandleTransmitDone(OK) `[0x00, 0x00]` (broadcast/no-ACK) MUST be accepted.
        let two_byte_ok = encode_status(5, &[0x00, 0x00]);
        let _ = ncp.feed_spinel_frame(&two_byte_ok, 120_000).unwrap();
        assert!(
            ncp.pending_spinel_tx.is_empty(),
            "2-byte LAST_STATUS(OK) must resolve pending StreamRaw TX"
        );
        let znp_frames = decode_znp_frames(ncp.drain_znp_tx());
        assert!(
            znp_frames.iter().any(|f| {
                f.subsys == zigbee_znp::MtSubsys::Af
                    && f.cmd1 == zigbee_znp::af_cmd::DATA_CONFIRM
                    && f.payload == [0x00, 1, 0x33]
            }),
            "2-byte LAST_STATUS(OK) must emit AF_DATA_CONFIRM(Success)"
        );
    }

    fn formed_ncp_on_channel(ch: u8) -> ZigbeeNcp<InMemoryNvStore> {
        let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), 0x0012_4B00_24A0_2626, None);
        let mask: u32 = 1u32 << ch;
        let set_ch = zigbee_znp::AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: mask,
        }
        .to_frame()
        .encode();
        ncp.feed_znp_bytes(&set_ch, 500);
        let _ = ncp.drain_znp_tx();
        let form = AppCnfBdbStartCommissioningReq { mode: 0x04 }
            .to_frame()
            .encode();
        ncp.feed_znp_bytes(&form, 1_000);
        ncp
    }

    #[test]
    fn ch26_sys_set_tx_power_and_stack_tune_clamp_srsp_and_spinel_to_0_dbm() {
        let mut ncp = formed_ncp_on_channel(26);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        // SYS_SET_TX_POWER(+20) on Ch 26 -> Spinel PhyTxPower(0) and server tx_power == 0.
        let set_req = zigbee_znp::SysSetTxPowerReq { tx_power: 20 }
            .to_frame()
            .encode();
        ncp.feed_znp_bytes(&set_req, 10_000);
        let znp_rsp = decode_znp_frames(ncp.drain_znp_tx());
        assert_eq!(znp_rsp[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(ncp.server().tx_power(), 0);
        let spinel = ncp.drain_spinel_tx();
        assert_eq!(spinel.len(), 1);
        let sp = decode_spinel_frame(&spinel[0]).unwrap();
        assert_eq!(sp.cmd, SpinelCmd::PropValueSet);
        assert_eq!(sp.prop, Some(SpinelProp::PhyTxPower));
        assert_eq!(sp.payload, &[0u8]);

        // SYS_STACK_TUNE(0x00, +20) on Ch 26 -> SRSP [0] and Spinel PhyTxPower(0).
        let tune_req = zigbee_znp::SysStackTuneReq {
            operation: 0x00,
            value: 20,
        }
        .to_frame()
        .encode();
        ncp.feed_znp_bytes(&tune_req, 20_000);
        let znp_rsp = decode_znp_frames(ncp.drain_znp_tx());
        assert_eq!(znp_rsp[0].payload, vec![0u8]);
        assert_eq!(ncp.server().tx_power(), 0);
        let spinel = ncp.drain_spinel_tx();
        assert_eq!(spinel.len(), 1);
        let sp = decode_spinel_frame(&spinel[0]).unwrap();
        assert_eq!(sp.prop, Some(SpinelProp::PhyTxPower));
        assert_eq!(sp.payload, &[0u8]);

        // Negative power (-5 dBm) on Ch 26 stays -5 dBm in both SRSP and Spinel.
        let neg_req = zigbee_znp::SysStackTuneReq {
            operation: 0x00,
            value: -5,
        }
        .to_frame()
        .encode();
        ncp.feed_znp_bytes(&neg_req, 30_000);
        let znp_rsp = decode_znp_frames(ncp.drain_znp_tx());
        assert_eq!(znp_rsp[0].payload, vec![(-5i8) as u8]);
        assert_eq!(ncp.server().tx_power(), -5);
        let spinel = ncp.drain_spinel_tx();
        assert_eq!(spinel.len(), 1);
        let sp = decode_spinel_frame(&spinel[0]).unwrap();
        assert_eq!(sp.prop, Some(SpinelProp::PhyTxPower));
        assert_eq!(sp.payload, &[(-5i8) as u8]);
    }

    #[test]
    fn ch26_rcp_init_emits_phy_tx_power_zero_when_unset() {
        let mut ncp = formed_ncp_on_channel(26);
        assert_eq!(ncp.tx_power_dbm, None);
        let init_frames = ncp.drain_spinel_tx();
        let decoded: Vec<_> = init_frames
            .iter()
            .map(|r| decode_spinel_frame(r).expect("decode init spinel frame"))
            .collect();
        let tx_power_frame = decoded
            .iter()
            .find(|f| f.prop == Some(SpinelProp::PhyTxPower))
            .expect("Ch 26 RCP init must emit PhyTxPower even when tx_power_dbm is None");
        assert_eq!(tx_power_frame.cmd, SpinelCmd::PropValueSet);
        assert_eq!(tx_power_frame.payload, &[0u8]);
        assert_eq!(ncp.server().tx_power(), 0);
    }

    #[test]
    fn ch26_apply_pending_channel_switch_caps_before_entering_and_restores_after_leaving() {
        let mut ncp = formed_ncp_on_channel(15);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        // Set +8 dBm while on Ch 15.
        let set_req = zigbee_znp::SysSetTxPowerReq { tx_power: 8 }
            .to_frame()
            .encode();
        ncp.feed_znp_bytes(&set_req, 10_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
        assert_eq!(ncp.server().tx_power(), 8);

        // Runtime switch Ch 15 -> Ch 26 must emit PhyTxPower(0) BEFORE PhyChan(26).
        ncp.apply_pending_channel_switch(26, 20_000);
        let enter_frames: Vec<_> = ncp
            .drain_spinel_tx()
            .into_iter()
            .map(|raw| {
                let f = decode_spinel_frame(&raw).unwrap();
                (f.prop.unwrap(), f.payload.to_vec())
            })
            .collect();
        assert_eq!(
            enter_frames,
            vec![
                (SpinelProp::PhyTxPower, vec![0u8]),
                (SpinelProp::PhyChan, vec![26u8]),
            ]
        );
        assert_eq!(ncp.server().tx_power(), 0);

        // Runtime switch Ch 26 -> Ch 15 must emit PhyChan(15) BEFORE restoring PhyTxPower(+8).
        ncp.apply_pending_channel_switch(15, 30_000);
        let leave_frames: Vec<_> = ncp
            .drain_spinel_tx()
            .into_iter()
            .map(|raw| {
                let f = decode_spinel_frame(&raw).unwrap();
                (f.prop.unwrap(), f.payload.to_vec())
            })
            .collect();
        assert!(
            leave_frames.len() >= 2,
            "expected PhyChan and PhyTxPower on Inter-PAN clear, got {leave_frames:?}"
        );
        assert_eq!(
            leave_frames[..2],
            [
                (SpinelProp::PhyChan, vec![15u8]),
                (SpinelProp::PhyTxPower, vec![8u8]),
            ]
        );
        assert_eq!(ncp.server().tx_power(), 8);
    }

    #[test]
    fn ch26_interpan_ctl_caps_before_entering_and_restores_after_clearing() {
        let mut ncp = formed_ncp_on_channel(15);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        // Set +8 dBm while on Ch 15.
        let set_req = zigbee_znp::SysSetTxPowerReq { tx_power: 8 }
            .to_frame()
            .encode();
        ncp.feed_znp_bytes(&set_req, 10_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        // AF_INTER_PAN_CTL(Set, 26) must emit PhyTxPower(0) BEFORE PhyChan(26).
        let ip_set = zigbee_znp::AfInterPanCtlReq {
            cmd: zigbee_znp::InterPanCtlCmd::Set as u8,
            data: [26, 0, 0, 0],
            data_len: 1,
        }
        .to_frame()
        .encode();
        ncp.feed_znp_bytes(&ip_set, 20_000);
        let _ = ncp.drain_znp_tx();
        let enter_frames: Vec<_> = ncp
            .drain_spinel_tx()
            .into_iter()
            .map(|raw| {
                let f = decode_spinel_frame(&raw).unwrap();
                (f.prop.unwrap(), f.payload.to_vec())
            })
            .collect();
        assert_eq!(
            enter_frames,
            vec![
                (SpinelProp::PhyTxPower, vec![0u8]),
                (SpinelProp::PhyChan, vec![26u8]),
            ]
        );
        assert_eq!(ncp.server().tx_power(), 0);

        // AF_INTER_PAN_CTL(Clr) must emit PhyChan(15) BEFORE restoring PhyTxPower(+8).
        let ip_clr = zigbee_znp::AfInterPanCtlReq {
            cmd: zigbee_znp::InterPanCtlCmd::Clr as u8,
            data: [0; 4],
            data_len: 0,
        }
        .to_frame()
        .encode();
        ncp.feed_znp_bytes(&ip_clr, 30_000);
        let _ = ncp.drain_znp_tx();
        let leave_frames: Vec<_> = ncp
            .drain_spinel_tx()
            .into_iter()
            .map(|raw| {
                let f = decode_spinel_frame(&raw).unwrap();
                (f.prop.unwrap(), f.payload.to_vec())
            })
            .collect();
        assert!(
            leave_frames.len() >= 2,
            "expected PhyChan and PhyTxPower on Inter-PAN clear, got {leave_frames:?}"
        );
        assert_eq!(
            leave_frames[..2],
            [
                (SpinelProp::PhyChan, vec![15u8]),
                (SpinelProp::PhyTxPower, vec![8u8]),
            ]
        );
        assert_eq!(ncp.server().tx_power(), 8);
    }

    #[test]
    fn phy_chan_mismatch_retries_after_2s_and_stops_when_confirmed() {
        let mut ncp = formed_ncp_on_channel(25);
        // Drain boot MTORR so next_wakeup_us reflects the PhyChan retry deadline directly.
        ncp.tick(1_000_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        assert_eq!(ncp.observed_phy_channel(), None);

        // MG24 reports it is still on Ch 15 (e.g., awaiting Thread consensus).
        ncp.feed_spinel_frame(&encode_spinel(SpinelProp::PhyChan, &[15]), 1_000_000)
            .unwrap();
        assert_eq!(ncp.observed_phy_channel(), Some(15));
        assert_eq!(ncp.phy_channel_sync_attempts, 0);
        assert_eq!(ncp.phy_channel_sync_retry_at_us, Some(3_000_000));
        assert!(ncp.next_wakeup_us(1_000_000).is_some_and(|t| t <= 3_000_000));

        // Repeated mismatch before 2 s must NOT postpone the scheduled retry.
        ncp.feed_spinel_frame(&encode_spinel(SpinelProp::PhyChan, &[15]), 2_500_000)
            .unwrap();
        assert_eq!(ncp.phy_channel_sync_retry_at_us, Some(3_000_000));

        // Before 2 s elapses, no PhyChan retry is emitted.
        ncp.tick(2_999_999);
        assert!(ncp
            .drain_spinel_tx()
            .into_iter()
            .all(|r| decode_spinel_frame(&r).unwrap().prop != Some(SpinelProp::PhyChan)));

        // At 2 s, tick() re-asserts PhyChan(25) and schedules next attempt for +2 s.
        ncp.tick(3_000_000);
        let retry_frames: Vec<_> = ncp
            .drain_spinel_tx()
            .into_iter()
            .filter_map(|r| {
                let f = decode_spinel_frame(&r).unwrap();
                (f.prop == Some(SpinelProp::PhyChan)).then(|| (f.cmd, f.payload.to_vec()))
            })
            .collect();
        assert_eq!(retry_frames, vec![(SpinelCmd::PropValueSet, vec![25u8])]);
        assert_eq!(ncp.phy_channel_sync_attempts, 1);
        assert_eq!(ncp.phy_channel_sync_retry_at_us, Some(5_000_000));

        // MG24 confirms Ch 25 -> retries stop immediately and state resets.
        ncp.feed_spinel_frame(&encode_spinel(SpinelProp::PhyChan, &[25]), 3_200_000)
            .unwrap();
        assert_eq!(ncp.observed_phy_channel(), Some(25));
        assert_eq!(ncp.phy_channel_sync_retry_at_us, None);
        assert_eq!(ncp.phy_channel_sync_attempts, 0);

        ncp.tick(10_000_000);
        assert!(
            ncp.drain_spinel_tx()
                .into_iter()
                .all(|r| decode_spinel_frame(&r).unwrap().prop != Some(SpinelProp::PhyChan)),
            "no further PhyChan retries may be emitted after confirmation"
        );
    }

    #[test]
    fn phy_chan_mismatch_retries_cap_at_30_attempts_and_ignore_invalid_payloads() {
        let mut ncp = formed_ncp_on_channel(25);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        // Out-of-range / malformed PhyChan replies are ignored.
        for bad in [&[][..], &[10][..], &[27][..], &[15, 0][..]] {
            ncp.feed_spinel_frame(&encode_spinel(SpinelProp::PhyChan, bad), 1_000)
                .unwrap();
        }
        assert_eq!(ncp.observed_phy_channel(), None);
        assert_eq!(ncp.phy_channel_sync_retry_at_us, None);

        // Trigger mismatch and exhaust all 30 retry attempts (60 s window).
        let mut now = 1_000_000u64;
        ncp.feed_spinel_frame(&encode_spinel(SpinelProp::PhyChan, &[15]), now)
            .unwrap();
        let mut emitted = 0usize;
        for _ in 0..35 {
            now += super::PHY_CHANNEL_SYNC_RETRY_INTERVAL_US;
            ncp.tick(now);
            emitted += ncp
                .drain_spinel_tx()
                .into_iter()
                .filter(|r| {
                    decode_spinel_frame(r).is_ok_and(|f| {
                        f.prop == Some(SpinelProp::PhyChan) && f.payload == [25u8]
                    })
                })
                .count();
        }
        assert_eq!(emitted, usize::from(super::PHY_CHANNEL_SYNC_MAX_ATTEMPTS));
        assert_eq!(
            ncp.phy_channel_sync_attempts,
            super::PHY_CHANNEL_SYNC_MAX_ATTEMPTS
        );
        assert_eq!(ncp.phy_channel_sync_retry_at_us, None);

        // Additional mismatch after exhaustion does not restart an infinite loop.
        ncp.feed_spinel_frame(&encode_spinel(SpinelProp::PhyChan, &[15]), now + 100_000)
            .unwrap();
        assert_eq!(ncp.phy_channel_sync_retry_at_us, None);
    }

    #[test]
    fn phy_chan_retry_respects_ch26_tx_power_order_and_interpan_override() {
        let mut ncp = formed_ncp_on_channel(26);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        // Set +8 dBm requested while on Ch 26 (clamped to 0 dBm immediately).
        ncp.tx_power_dbm = Some(8);
        ncp.feed_spinel_frame(&encode_spinel(SpinelProp::PhyChan, &[15]), 1_000_000)
            .unwrap();
        ncp.tick(3_000_000);
        let enter_26: Vec<_> = ncp
            .drain_spinel_tx()
            .into_iter()
            .filter_map(|r| {
                let f = decode_spinel_frame(&r).unwrap();
                let prop = f.prop?;
                matches!(prop, SpinelProp::PhyTxPower | SpinelProp::PhyChan)
                    .then(|| (prop, f.payload.to_vec()))
            })
            .collect();
        // Retry entering Ch 26 while MG24 is still on Ch 15 emits only PhyChan(26)
        // (no PhyTxPower(0)) so Thread on Ch 15 is not throttled every 2 s; MG24 clamps
        // TX power to 0 dBm inside apply_home_channel_switch(26).
        assert_eq!(enter_26, vec![(SpinelProp::PhyChan, vec![26u8])]);

        // Switch home Ch 26 -> Ch 25, then simulate MG24 still reporting Ch 26.
        ncp.apply_pending_channel_switch(25, 3_500_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
        ncp.feed_spinel_frame(&encode_spinel(SpinelProp::PhyChan, &[26]), 4_000_000)
            .unwrap();
        // Clamped PhyTxPower(0) reported while observed_phy_channel is still Ch 26
        // must NOT clobber the user's requested +8 dBm or server cached power.
        ncp.feed_spinel_frame(&encode_spinel(SpinelProp::PhyTxPower, &[0u8]), 4_100_000)
            .unwrap();
        assert_eq!(ncp.tx_power_dbm, Some(8));
        assert_eq!(ncp.server().tx_power(), 8);
        ncp.tick(6_000_000);
        let leave_26: Vec<_> = ncp
            .drain_spinel_tx()
            .into_iter()
            .filter_map(|r| {
                let f = decode_spinel_frame(&r).unwrap();
                let prop = f.prop?;
                matches!(prop, SpinelProp::PhyTxPower | SpinelProp::PhyChan)
                    .then(|| (prop, f.payload.to_vec()))
            })
            .collect();
        assert_eq!(
            leave_26,
            vec![
                (SpinelProp::PhyChan, vec![25u8]),
                (SpinelProp::PhyTxPower, vec![8u8]),
            ]
        );

        // During Inter-PAN override onto Ch 11 (home Ch 25), PropValueIs(PhyChan, &[11])
        // confirms the override and does NOT emit PhyChan(25).
        let ip_set = zigbee_znp::AfInterPanCtlReq {
            cmd: zigbee_znp::InterPanCtlCmd::Set as u8,
            data: [11, 0, 0, 0],
            data_len: 1,
        }
        .to_frame()
        .encode();
        ncp.feed_znp_bytes(&ip_set, 7_000_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        ncp.feed_spinel_frame(&encode_spinel(SpinelProp::PhyChan, &[11]), 7_100_000)
            .unwrap();
        assert_eq!(ncp.observed_phy_channel(), Some(11));
        assert_eq!(ncp.phy_channel_sync_retry_at_us, None);
        ncp.tick(10_000_000);
        assert!(ncp
            .drain_spinel_tx()
            .into_iter()
            .all(|r| decode_spinel_frame(&r).unwrap().prop != Some(SpinelProp::PhyChan)));
    }

    #[test]
    fn form_network_directly_on_ch25_via_bdb_set_channel_and_nv_chanlist_has_zero_ch15_leak() {
        // Path A: BDB_SET_CHANNEL(1 << 25)
        let mut ncp_bdb = formed_ncp_on_channel(25);
        assert_eq!(ncp_bdb.server().channel(), 25);
        assert_eq!(ncp_bdb.host().unwrap().config().channel, 25);
        let bdb_phy_chans: Vec<u8> = ncp_bdb
            .drain_spinel_tx()
            .into_iter()
            .filter_map(|r| {
                let f = decode_spinel_frame(&r).ok()?;
                (f.prop == Some(SpinelProp::PhyChan) && f.payload.len() == 1)
                    .then(|| f.payload[0])
            })
            .collect();
        assert_eq!(bdb_phy_chans, vec![25u8]);

        // Path B: Pre-populated NV_CHANLIST(1 << 25) before formation (no BDB_SET_CHANNEL command).
        let mut nv = InMemoryNvStore::new();
        assert!(zigbee_znp::NvStore::try_set(
            &mut nv,
            zigbee_znp::nv::NV_SYS_ID_OSAL,
            zigbee_znp::nv::NV_CHANLIST,
            zigbee_znp::nv::NV_OSAL_SUB_ID,
            &(1u32 << 25).to_le_bytes(),
        ));
        let mut ncp_nv = ZigbeeNcp::new(nv, 0x0012_4B00_24A0_2525, None);
        ncp_nv.feed_znp_bytes(
            &AppCnfBdbStartCommissioningReq { mode: 0x04 }
                .to_frame()
                .encode(),
            1_000,
        );
        assert_eq!(ncp_nv.server().channel(), 25);
        assert_eq!(ncp_nv.host().unwrap().config().channel, 25);
        let nv_phy_chans: Vec<u8> = ncp_nv
            .drain_spinel_tx()
            .into_iter()
            .filter_map(|r| {
                let f = decode_spinel_frame(&r).ok()?;
                (f.prop == Some(SpinelProp::PhyChan) && f.payload.len() == 1)
                    .then(|| f.payload[0])
            })
            .collect();
        assert_eq!(nv_phy_chans, vec![25u8]);
    }
}
