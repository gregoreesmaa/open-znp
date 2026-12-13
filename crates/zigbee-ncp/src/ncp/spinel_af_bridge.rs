//! Spinel `IID 1` TX/RX framing, TID tracking, radio recovery, `AF_DATA_CONFIRM`
//! correlation, and RAIL RSSI -> Zigbee LQI conversion.

use alloc::vec::Vec;

use ieee802154_core::frame::MAX_PSDU_LEN;
use ieee802154_core::spinel::{
    decode_spinel_frame, decode_stream_raw_rx, decode_uint21, encode_spinel_frame, Iid, SpinelCmd,
    SpinelFrame, SpinelHeader, SpinelProp, SPINEL_MD_FLAG_BAD_FCS, SPINEL_MD_FLAG_TX,
};
use zigbee_host::{HostError, HostEvent, SpinelTxMeta, ZigbeeHost};
use zigbee_znp::{NvStore, ZnpStatus};

use super::{FrameQueue, ZigbeeNcp};

/// OpenThread `SPINEL_STATUS_*` values matching `specs/openthread-spinel.h` and `open-multipan`.
const SPINEL_STATUS_OK: u32 = 0;
const SPINEL_STATUS_DROPPED: u32 = 14;
const SPINEL_STATUS_NO_ACK: u32 = 17;
const SPINEL_STATUS_CCA_FAILURE: u32 = 18;
/// OpenThread `SPINEL_STATUS_RESET__*` range (`112..=120`).
const SPINEL_STATUS_RESET_MIN: u32 = 112;
const SPINEL_STATUS_RESET_MAX: u32 = 120;

/// Default LQI reported on `AF_INCOMING_MSG` when bare-PSDU Spinel RX has no metadata.
const DEFAULT_LINK_QUALITY: u8 = 200;

/// Maximum time an async `PendingAfConfirm` entry may remain unresolved before
/// expiring with `AF_DATA_CONFIRM(ZnpStatus::ApsNoAck)` (15 seconds).
const PENDING_AF_CONFIRM_TIMEOUT_US: u64 = 15_000_000;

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
/// never stalls Zigbee2MQTT (`LL9-1` / `LL10-3`).
const SPINEL_TX_CONFIRM_TIMEOUT_US: u64 = 2_000_000;

/// Maximum `immediate_tx` frames drained per flush burst in real RCP mode so bursts never
/// overflow MG24's 16-slot `zigbee_normal` arbiter queue (`LL11-4`).
const MAX_SPINEL_TX_BURST: usize = 12;

#[derive(Clone, Copy)]
pub(crate) struct PendingSpinelTxConfirm {
    pub(crate) enqueued_at_us: u64,
    pub(crate) unicast_dst: Option<u16>,
    pub(crate) af_confirm: Option<(u8, u8)>,
    pub(crate) tid: u8,
}
const _: () = assert!(core::mem::size_of::<PendingSpinelTxConfirm>() == 16);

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
    /// Feed one decoded Spinel `IID 1` frame received from the MultiPAN RCP (MG24).
    ///
    /// Auto-detects OpenThread `StreamRaw` RX metadata (`u16 LE len || psdu || meta`)
    /// vs bare PSDU, handles unsolicited MG24 `STATUS_RESET_*` (`112..=120`) by
    /// automatically re-emitting radio init frames, dispatches in a single decryption
    /// pass into [`ZigbeeHost::handle_mac_psdu_rx_raw`], flushes immediate Spinel
    /// replies into `spinel_tx`, and translates [`HostEvent`]s into ZNP `AREQ` indications.
    pub fn feed_spinel_frame(
        &mut self,
        frame: &[u8],
        now_us: u64,
    ) -> Result<Option<HostEvent>, HostError> {
        self.last_tick_us = self.last_tick_us.max(now_us);
        if self.host.is_none() {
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
        let (psdu, rx_lqi_opt, rx_rssi): (&[u8], Option<u8>, Option<i8>) =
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
                        (p, Some(derived_lqi), rssi_opt)
                    }
                    _ => (sp.payload, None, None),
                }
            } else {
                (sp.payload, None, None)
            };

        // LL5-1: Reconcile/gate FC persistence BEFORE feeding RX to `ZigbeeHost` so no
        // auto-reply is encrypted with an unreconciled or unpersisted frame counter.
        if self.check_or_retry_fc_persist_blocked(now_us) {
            return Ok(None);
        }

        let (event, aps_meta) = match self.host.as_mut() {
            Some(host) => host.handle_mac_psdu_rx_raw_zero_alloc(psdu, rx_lqi_opt, now_us)?,
            None => return Ok(None),
        };
        let rx_lqi = rx_lqi_opt.unwrap_or(DEFAULT_LINK_QUALITY);

        // Flush any immediate Spinel replies generated by `handle_mac_psdu_rx_raw`
        // (Beacon response, Association response, Rejoin response, APS ACK,
        // ZDO auto-replies, TCLK Transport-Key/Confirm-Key).
        if let Some((new_ch, due_us)) = self.pending_channel_switch {
            if now_us >= due_us {
                self.apply_pending_channel_switch(new_ch.get(), now_us);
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
                            || sp.payload.len() >= 3
                            || status != SPINEL_STATUS_OK)
                    {
                        self.handle_spinel_tx_status(sp.header.tid, status, now_us);
                    }
                }
            } else if sp.prop == Some(SpinelProp::PhyTxPower) {
                // LL9-4: Update ZnpServer's cached TX power when MG24 reports its clamped dBm value.
                if let Some(&raw_dbm) = sp.payload.first() {
                    let dbm = raw_dbm as i8;
                    self.tx_power_dbm = Some(dbm);
                    self.server.set_tx_power(dbm);
                }
            }
        }
        HostEvent::SpinelControl {
            cmd: sp.cmd,
            prop: sp.prop,
        }
    }

    #[cold]
    #[inline(never)]
    fn emit_radio_recovery_frames(&mut self) {
        let (init_frames, src_match_frames) = match self.host.as_mut() {
            Some(host) => (host.init_spinel_frames(), host.recovery_src_match_frames()),
            None => return,
        };
        // MM1-5 / MM11-3a / MM12-1: Drain in-flight Spinel TX confirms and pending non-ACK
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
        for f in init_frames {
            self.push_spinel_tx(&f);
        }
        for f in src_match_frames {
            self.push_spinel_tx(&f);
        }
        if let Some(dbm) = self.tx_power_dbm {
            self.push_spinel_set(SpinelProp::PhyTxPower, &[dbm as u8]);
        }
        self.push_spinel_set(SpinelProp::PhyEnabled, &[1]);
        self.push_spinel_set(SpinelProp::MacRawStreamEnabled, &[1]);
    }

    pub(super) fn push_spinel_tx(&mut self, frame: &[u8]) {
        let ch = self.host.as_ref().map_or(15, |h| h.config().channel);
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
        let mut evicted_confirms = Vec::new();
        flush_host_spinel_into(
            self.host.as_deref_mut(),
            &mut self.spinel_tx,
            &mut evicted_confirms,
            &mut self.pending_spinel_tx,
            &mut self.pending_non_ack_af_confirms,
            self.use_ot_stream_raw_meta,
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
            SPINEL_STATUS_DROPPED | SPINEL_STATUS_CCA_FAILURE => ZnpStatus::MacChannelAccessFailure,
            _ => ZnpStatus::Failure,
        };
        if let Some((ep, trans_id)) = entry.af_confirm {
            self.push_af_data_confirm(znp_status.as_u8(), ep, trans_id);
        }
        if status == SPINEL_STATUS_NO_ACK {
            if let Some(dst_addr) = entry.unicast_dst {
                if let Some(host) = self.host.as_deref_mut() {
                    host.handle_mac_no_ack_for_dst(dst_addr, now_us);
                }
            }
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

    pub(crate) fn push_spinel_set(&mut self, prop: SpinelProp, payload: &[u8]) {
        // MM1-4: Use TID = 0 for control property sets so they never collide with in-flight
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

pub(crate) fn push_spinel_tx_with_channel_into(
    spinel_tx: &mut FrameQueue,
    use_ot_stream_raw_meta: bool,
    channel: u8,
    occupied_tids: u16,
    track_tid: bool,
    frame: &[u8],
) -> Option<u8> {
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
                // NN1-1 / NN9-1 / NN11-1: Fire-and-forget frames stamp TID = 0 per Spinel
                // §2.1.3 / §3.1 so they never solicit unsolicited TX-done notifications or
                // collide with tracked TIDs 1..=15.
                let tid = if !track_tid {
                    0
                } else {
                    // MM1-4: Avoid assigning a TID currently occupied in `pending_spinel_tx`.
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
                };
                let ack_req = psdu.first().is_some_and(|b| (b & (1 << 5)) != 0);
                // MM10-1: Always emit a valid `C` channel byte (11..=26) in OpenThread
                // StreamRaw TX metadata:
                // - ack_req == true:  [hdr, cmd, prop, psdu_len_le(2), psdu, ch]
                // - ack_req == false: [hdr, cmd, prop, psdu_len_le(2), psdu, ch, 4, 0]
                let ch = if (11..=26).contains(&channel) {
                    channel
                } else {
                    15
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
        spinel_tx.push_spinel_masked(first & 0xF0, rest);
    }
    None
}

pub(crate) fn flush_host_spinel_into(
    host: Option<&mut ZigbeeHost>,
    spinel_tx: &mut FrameQueue,
    evicted_confirms: &mut Vec<(u8, u8, u8)>,
    pending_spinel_tx: &mut Vec<PendingSpinelTxConfirm>,
    pending_non_ack_af_confirms: &mut Vec<PendingNonAckAfConfirm>,
    use_ot_stream_raw_meta: bool,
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
    // NN1-1 / NN9-1 / NN11-1 / Gate 1-1: Pause tracked StormShaper emission when fewer than 2
    // Spinel TIDs (out of 1..=15) remain free so a 2-frame StormShaper tick (1 broadcast + 1
    // unicast) always has >= 2 free TIDs instead of wrapping/evicting, while still draining
    // fire-and-forget (`TID = 0`) immediate replies.
    let allow_shaper = !use_ot_stream_raw_meta || pending_spinel_tx.len() <= 13;
    let mut occupied = if use_ot_stream_raw_meta {
        occupied_tid_mask(pending_spinel_tx)
    } else {
        0
    };
    host.tick_with_burst_cap_and_shaper_meta(now_us, burst_cap, allow_shaper, |frame, meta| {
        let (track_tid, non_ack_confirm) = if use_ot_stream_raw_meta {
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
            if let SpinelTxMeta::UnicastNoAck {
                dst_addr,
                aps_counter,
            } = meta
            {
                if let Some((ep, trans_id)) = take_non_ack_af_confirm(
                    pending_non_ack_af_confirms,
                    false,
                    dst_addr,
                    aps_counter,
                ) {
                    evicted_confirms.push((ZnpStatus::Success.as_u8(), ep, trans_id));
                }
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
        if use_ot_stream_raw_meta {
            if let Some(tid) = emitted_tid {
                let pending_entry = match meta {
                    SpinelTxMeta::InFlightUnicast { dst_addr, .. } => {
                        Some(PendingSpinelTxConfirm {
                            enqueued_at_us: now_us,
                            unicast_dst: Some(dst_addr),
                            af_confirm: None,
                            tid,
                        })
                    }
                    SpinelTxMeta::UnicastNoAck { dst_addr, .. } => Some(PendingSpinelTxConfirm {
                        enqueued_at_us: now_us,
                        unicast_dst: Some(dst_addr),
                        af_confirm: non_ack_confirm,
                        tid,
                    }),
                    SpinelTxMeta::Broadcast { .. } if non_ack_confirm.is_some() => {
                        Some(PendingSpinelTxConfirm {
                            enqueued_at_us: now_us,
                            unicast_dst: None,
                            af_confirm: non_ack_confirm,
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
