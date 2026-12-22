// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zigbee PRO Network Layer Broadcasts & BTT Helpers (`05-3474-23` §3.6.6 / R21 §3.6.5, `docs/SPEC_INDEX.md` #1):
//! - Incoming multi-hop NWK broadcast relay (`radius > 1` -> `radius - 1`) and 9 s incoming BTT
//!   deduplication keyed on `(src_addr, nwk_seq)` (`05-3474-23` §3.6.6 pp. 392–395, Table 3-81).
//! - `NWK_BROADCAST_ALL (0xFFFF)` MAC-unicast buffering into `indirect_tx_queue` for direct sleepy
//!   end-device children (`05-3474-23` §3.6.6 pp. 394–395, items 1a–1c).
//! - APS broadcast enqueueing, Permit-Join ZDO broadcast, and encrypted NWK broadcast Spinel builder.

use alloc::vec::Vec;

use ieee802154_core::frame::{Addr, MAX_PSDU_LEN};

use crate::aps_zcl::{
    build_zdo_mgmt_permit_joining_req, ApsDeliveryMode, ApsHeader,
    ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ,
};
use crate::host::{
    HostError, ZigbeeHost, COORDINATOR_SHORT_ADDR, MAC_BROADCAST_ADDR, MAX_INDIRECT_TX_DEVICES,
};
use crate::nwk::{
    encrypt_nwk_frame_into, DeviceType, NwkAuxSecHeader, NwkDiscoverRoute, NwkFrameControl,
    NwkHeader, NWK_BROADCAST_ALL, NWK_BROADCAST_ROUTERS, NWK_BROADCAST_RX_ON_IDLE,
    NWK_CMD_LINK_STATUS, NWK_CMD_ROUTE_REQUEST,
};
use crate::storm_shaper::{BroadcastTx, BTT_WINDOW_US};

/// Maximum concurrent entries in the incoming Broadcast Transaction Table (`05-3474-23` Table 3-81).
#[cfg(all(feature = "tables-128", not(feature = "tables-256")))]
pub(in crate::host) const MAX_INCOMING_BTT_ENTRIES: usize = 32;
/// Maximum concurrent entries in the incoming Broadcast Transaction Table (`05-3474-23` Table 3-81).
#[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
pub(in crate::host) const MAX_INCOMING_BTT_ENTRIES: usize = 64;

/// Maximum concurrent incoming BTT entries held by a single untrusted `src_addr` (`6`), preventing
/// one noisy or spoofed untrusted sender from exhausting BTT slots.
pub(in crate::host) const MAX_INCOMING_BTT_PER_SRC: usize = 6;

// VENDOR-QUIRK(ikea-rodret-styrbar): Expand per-trusted-sender BTT window to 16 entries with
// oldest-entry ring eviction so rapid remote presses (>6 in 9 s) are never silently dropped.
/// Maximum concurrent incoming BTT entries retained per trusted `src_addr` (`16`).
///
/// Rapidly-pressed trusted remotes (e.g., IKEA RODRET / Symfonisk dimmers sending >6 APS
/// groupcasts/broadcasts within the 9 s `BTT_WINDOW_US`) must not be silently dropped at 6.
/// Retaining up to 16 unique `(src_addr, seq_num)` entries preserves 9 s duplicate detection
/// across rapid bursts while bounding any single sender to at most 16/64 BTT slots; beyond 16
/// in 9 s, the oldest entry for that same `src_addr` is evicted so new unique presses are
/// always accepted without starving other senders.
#[cfg(feature = "vendor-quirks")]
pub(in crate::host) const MAX_INCOMING_BTT_TRUSTED_PER_SRC: usize = 16;

/// Maximum concurrent incoming BTT entries held by untrusted (unknown & unbound) senders while
/// Permit-Join is open (`4`), preventing fabricated `aux.source_ieee` floods from exhausting BTT.
pub(in crate::host) const MAX_INCOMING_BTT_UNTRUSTED: usize = 4;

/// Single Broadcast Transaction Record (`05-3474-23` §3.6.6 Table 3-81, p. 394).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IncomingBttEntry {
    src_addr: u16,
    seq_num: u8,
    inserted_at_us: u64,
    trusted: bool,
}

/// Incoming NWK Broadcast Transaction Table (BTT) keyed on `(src_addr, seq_num)` with
/// `nwkNetworkBroadcastDeliveryTime` (`9 s` = [`BTT_WINDOW_US`]) expiry (`05-3474-23` §3.6.6 p. 394).
#[derive(Clone, Debug, Default)]
pub(in crate::host) struct IncomingBtt {
    entries: Vec<IncomingBttEntry>,
}

impl IncomingBtt {
    pub(in crate::host) fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Prune expired BTRs and record `(src_addr, seq_num)` at `now_us`.
    ///
    /// Returns `true` if this is a brand-new broadcast transaction, or `false` if it is a
    /// duplicate within `BTT_WINDOW_US` (9 s) or if the BTT is full (`05-3474-23` §3.6.6 p. 394).
    pub(in crate::host) fn record(
        &mut self,
        src_addr: u16,
        _auth_src_ieee: u64,
        seq_num: u8,
        trusted: bool,
        now_us: u64,
    ) -> bool {
        let mut write = 0usize;
        let mut duplicate = false;
        let mut src_count = 0usize;
        let mut untrusted_count = 0usize;
        let mut oldest_untrusted_src: Option<(usize, u64)> = None;
        #[cfg(feature = "vendor-quirks")]
        let mut oldest_src: Option<(usize, u64)> = None;
        let mut oldest_untrusted_any: Option<(usize, u64)> = None;

        // Single-pass expiry compaction + duplicate detection + per-src/untrusted accounting
        // ( `05-3474-23` §3.6.6 Table 3-81: cap per-originator `src_addr`, not 1-hop relayer).
        for read in 0..self.entries.len() {
            let e = self.entries[read];
            if now_us.saturating_sub(e.inserted_at_us) >= BTT_WINDOW_US {
                continue;
            }
            if write != read {
                self.entries[write] = e;
            }
            let idx = write;
            write += 1;

            if e.src_addr == src_addr {
                if e.seq_num == seq_num {
                    duplicate = true;
                }
                src_count += 1;
                #[cfg(feature = "vendor-quirks")]
                if oldest_src.is_none_or(|(_, ts)| e.inserted_at_us < ts) {
                    oldest_src = Some((idx, e.inserted_at_us));
                }
                if !e.trusted && oldest_untrusted_src.is_none_or(|(_, ts)| e.inserted_at_us < ts) {
                    oldest_untrusted_src = Some((idx, e.inserted_at_us));
                }
            }
            if !e.trusted {
                untrusted_count += 1;
                if oldest_untrusted_any.is_none_or(|(_, ts)| e.inserted_at_us < ts) {
                    oldest_untrusted_any = Some((idx, e.inserted_at_us));
                }
            }
        }
        self.entries.truncate(write);
        if duplicate {
            return false;
        }
        if !trusted {
            if src_count >= MAX_INCOMING_BTT_PER_SRC
                || untrusted_count >= MAX_INCOMING_BTT_UNTRUSTED
                || self.entries.len() >= MAX_INCOMING_BTT_ENTRIES
            {
                return false;
            }
        } else {
            // VENDOR-QUIRK(ikea-rodret-styrbar): Reclaim any untrusted slot on this `src_addr`
            // once above `MAX_INCOMING_BTT_PER_SRC`, and evict the oldest entry for this same
            // `src_addr` once at `MAX_INCOMING_BTT_TRUSTED_PER_SRC` so rapid trusted remote
            // presses (>6 in 9 s) are never silently dropped while keeping each sender's BTT
            // footprint strictly bounded.
            #[cfg(feature = "vendor-quirks")]
            let evict_idx = if src_count >= MAX_INCOMING_BTT_TRUSTED_PER_SRC {
                oldest_untrusted_src.or(oldest_src).map(|(idx, _)| idx)
            } else if src_count >= MAX_INCOMING_BTT_PER_SRC {
                oldest_untrusted_src.map(|(idx, _)| idx)
            } else {
                None
            };
            #[cfg(not(feature = "vendor-quirks"))]
            let evict_idx = if src_count >= MAX_INCOMING_BTT_PER_SRC {
                let Some((idx, _)) = oldest_untrusted_src else {
                    return false;
                };
                Some(idx)
            } else {
                None
            };
            if let Some(idx) = evict_idx {
                self.entries.remove(idx);
            } else if self.entries.len() >= MAX_INCOMING_BTT_ENTRIES {
                let Some((idx, _)) = oldest_untrusted_any else {
                    return false;
                };
                self.entries.remove(idx);
            }
        }
        self.entries.push(IncomingBttEntry {
            src_addr,
            seq_num,
            inserted_at_us: now_us,
            trusted,
        });
        true
    }
}

/// Return `true` iff `dst_addr` is a NWK broadcast destination that matches a Zigbee Coordinator
/// (`05-3474-23` §3.6.6 Table 3-80, p. 392: `0xFFFF`, `0xFFFD`, `0xFFFC`).
#[inline]
pub(in crate::host) const fn is_coordinator_broadcast_dst(dst_addr: u16) -> bool {
    matches!(
        dst_addr,
        NWK_BROADCAST_ALL | NWK_BROADCAST_RX_ON_IDLE | NWK_BROADCAST_ROUTERS
    )
}

impl ZigbeeHost {
    /// Enqueue an APS data broadcast frame through the StormShaper broadcast token bucket.
    pub fn enqueue_aps_broadcast(
        &mut self,
        dst_addr: u16,
        radius: u8,
        aps_payload: Vec<u8>,
    ) -> bool {
        self.shaper.enqueue_broadcast(BroadcastTx {
            dst_addr,
            is_nwk_command: false,
            radius,
            payload: aps_payload,
        })
    }

    /// Open or close Zigbee Permit-Join AND enqueue a rate-limited NWK broadcast (`0xFFFC`)
    /// carrying ZDO `Mgmt_Permit_Joining_req` (`0x0036`) through the StormShaper.
    ///
    /// Per Zigbee 3.0 / BDB `13-0402` §8.3, `duration_secs` is clamped to `254` (`0xFE`).
    pub fn enqueue_permit_join_broadcast(&mut self, duration_secs: u8, now_us: u64) -> bool {
        let clamped = duration_secs.min(254);
        let tsn = self.shaper.alloc_zcl_tsn();
        let aps_cnt = self.shaper.alloc_aps_counter();
        let mut zdo_aps = ApsHeader::zdo(
            ApsDeliveryMode::Broadcast,
            ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ,
            aps_cnt,
            false,
        )
        .encode();
        zdo_aps.extend_from_slice(&build_zdo_mgmt_permit_joining_req(tsn, clamped, true));
        let enqueued = self.enqueue_aps_broadcast(NWK_BROADCAST_ROUTERS, 30, zdo_aps);
        if enqueued {
            self.permit_join(clamped, now_us);
        }
        enqueued
    }

    /// Buffer an encrypted `NWK_BROADCAST_ALL (0xFFFF)` frame into `indirect_tx_queue` as a MAC
    /// unicast (`ack_request = true`) for every direct sleepy end-device child except `nwk_src`
    /// (`05-3474-23` §3.6.6 pp. 394–395, items 1a–1c).
    pub(in crate::host) fn buffer_broadcast_for_sleepy_children(
        &mut self,
        nwk_src: u16,
        encrypted_nwk_bytes: &[u8],
        now_us: u64,
    ) {
        if self.sleepy_neighbors.is_empty() {
            return;
        }
        let mut targets = [(0u16, 0u64); MAX_INDIRECT_TX_DEVICES];
        let mut count = 0usize;
        for &short_addr in &self.sleepy_neighbors {
            if short_addr != nwk_src && self.is_sleepy_direct_neighbor(short_addr) {
                if let Some(&child_ieee) = self.short_to_ieee.get(&short_addr) {
                    if count < targets.len() {
                        targets[count] = (short_addr, child_ieee);
                        count += 1;
                    }
                }
            }
        }
        for &(child_short, child_ieee) in &targets[..count] {
            if let Ok(frame) = self.wrap_mac_data_spinel(child_short, true, encrypted_nwk_bytes) {
                self.enqueue_indirect_broadcast_spinel_for_ieee(child_ieee, frame, now_us);
            }
        }
    }

    pub(in crate::host) fn collect_expected_passive_ack_relayers(
        &self,
        exclude_short: Option<u16>,
        exclude_originator: Option<u16>,
    ) -> Vec<u16> {
        self.neighbors
            .iter()
            .filter(|n| {
                n.device_type == DeviceType::Router
                    && n.outgoing_cost > 0
                    && n.short_addr != COORDINATOR_SHORT_ADDR
                    && n.short_addr < 0xFFF8
                    && Some(n.short_addr) != exclude_short
                    && Some(n.short_addr) != exclude_originator
            })
            .map(|n| n.short_addr)
            .collect()
    }

    /// Encrypt `nwk_hdr` + `nwk_payload` with a fresh NWK frame counter and current network key,
    /// then wrap into a MAC broadcast Spinel frame in `out`.
    pub(in crate::host) fn encrypt_and_wrap_broadcast_spinel_into(
        &mut self,
        nwk_hdr: &NwkHeader,
        nwk_payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let aux = NwkAuxSecHeader::network_key(
            self.alloc_nwk_frame_counter()?,
            self.config.ext_addr,
            self.config.network_key_seq_num,
        );
        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let nwk_len =
            encrypt_nwk_frame_into(nwk_hdr, &aux, nwk_payload, &self.nwk_cipher, &mut nwk_buf)?;
        self.wrap_mac_data_spinel_into(MAC_BROADCAST_ADDR, false, &nwk_buf[..nwk_len], out)
    }

    pub(in crate::host) fn register_pending_passive_ack(
        &mut self,
        nwk_hdr: NwkHeader,
        nwk_payload: Vec<u8>,
        expected_relayers: Vec<u16>,
        quorum_remaining: u8,
        now_us: u64,
    ) {
        if self.config.passive_ack_retries == 0
            || expected_relayers.is_empty()
            || quorum_remaining == 0
        {
            return;
        }
        if self.pending_passive_acks.len() >= crate::storm_shaper::BTT_MAX_ACTIVE {
            self.pending_passive_acks.remove(0);
        }
        let quorum = quorum_remaining.min(expected_relayers.len().min(3) as u8);
        self.pending_passive_acks
            .push(crate::host::PendingBroadcastPassiveAck {
                nwk_hdr,
                nwk_payload,
                expected_relayers,
                quorum_remaining: quorum,
                retries_left: self.config.passive_ack_retries,
                next_retry_us: now_us.saturating_add(crate::nwk::NWK_PASSIVE_ACK_TIMEOUT_US),
            });
    }

    /// Process an incoming NWK broadcast (`0xFFFF`, `0xFFFD`, `0xFFFC`) against the 9 s incoming
    /// BTT, relaying once with `radius - 1` when `radius > 1` and buffering `0xFFFF` for direct
    /// sleepy children (`05-3474-23` §3.6.6 pp. 392–395 & §3.3.1.1.8 p. 291).
    ///
    /// Returns `Ok(true)` if the broadcast is new and should be delivered locally, or `Ok(false)`
    /// if it is a duplicate (or BTT full) and MUST be dropped.
    pub(in crate::host) fn handle_incoming_broadcast(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        auth_src_ieee: u64,
        nwk_payload: &[u8],
        auth_src_trusted: bool,
        now_us: u64,
    ) -> Result<bool, HostError> {
        if !self.incoming_btt.record(
            nwk_header.src_addr,
            auth_src_ieee,
            nwk_header.seq_num,
            auth_src_trusted,
            now_us,
        ) {
            return Ok(false);
        }
        if auth_src_trusted && nwk_header.radius > 1 {
            let mut relay_hdr = nwk_header.clone();
            relay_hdr.radius -= 1;
            relay_hdr.frame_ctrl.discover_route = NwkDiscoverRoute::Suppress;
            relay_hdr.frame_ctrl.source_route = false;
            relay_hdr.frame_ctrl.end_device_initiator = false;
            relay_hdr.source_route = None;
            // Zigbee PRO `05-3474-23` §3.6.6: delay relayed broadcast by pseudo-random
            // jitter in `0..=64_000` us (`nwkcMaxBroadcastJitter`). Encrypt at TX time so
            // the NWK frame counter is always fresh relative to any intervening coordinator TX.
            let jitter_us = ((u64::from(nwk_header.src_addr)
                ^ (u64::from(nwk_header.seq_num) << 8)
                ^ (now_us & 0xFFFF))
                .wrapping_mul(2_654_435_761))
                % 64_001;
            let exclude_mac_src = match mac_src {
                Addr::Short(s) => Some(s),
                Addr::Extended(e) => self.ieee_to_short(e),
                Addr::None => None,
            };
            let passive_ack = relay_hdr.radius > 1;
            let expected_relayers = if passive_ack && self.config.passive_ack_retries > 0 {
                self.collect_expected_passive_ack_relayers(
                    exclude_mac_src,
                    Some(nwk_header.src_addr),
                )
            } else {
                Vec::new()
            };
            if nwk_header.dst_addr == NWK_BROADCAST_ALL && !self.sleepy_neighbors.is_empty() {
                let nwk_fc = self.alloc_nwk_frame_counter()?;
                let relay_aux = NwkAuxSecHeader::network_key(
                    nwk_fc,
                    self.config.ext_addr,
                    self.config.network_key_seq_num,
                );
                let mut nwk_buf = [0u8; MAX_PSDU_LEN];
                let nwk_len = encrypt_nwk_frame_into(
                    &relay_hdr,
                    &relay_aux,
                    nwk_payload,
                    &self.nwk_cipher,
                    &mut nwk_buf,
                )?;
                self.buffer_broadcast_for_sleepy_children(
                    nwk_header.src_addr,
                    &nwk_buf[..nwk_len],
                    now_us,
                );
            }
            if self.delayed_broadcast_relays.len() >= crate::storm_shaper::BTT_MAX_ACTIVE {
                self.delayed_broadcast_relays.remove(0);
            }
            let quorum_remaining = expected_relayers.len().min(3) as u8;
            self.delayed_broadcast_relays
                .push(crate::host::DelayedBroadcastRelay {
                    nwk_hdr: relay_hdr,
                    nwk_payload: nwk_payload.to_vec(),
                    due_us: now_us.saturating_add(jitter_us),
                    passive_ack,
                    expected_relayers,
                    quorum_remaining,
                });
        }
        Ok(true)
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn build_broadcast_parts_spinel_into(
        &mut self,
        dst_addr: u16,
        radius: u8,
        is_nwk_command: bool,
        payload: &[u8],
        now_us: u64,
        record_passive_ack: bool,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let mut nwk_fcf = if is_nwk_command {
            NwkFrameControl::command_secured()
        } else {
            NwkFrameControl::data_secured()
        };
        nwk_fcf.discover_route = NwkDiscoverRoute::Suppress;
        nwk_fcf.src_ieee = is_nwk_command;
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: if radius == 0 { 30 } else { radius },
            seq_num: self.alloc_nwk_seq(),
            dst_ieee: None,
            src_ieee: is_nwk_command.then_some(self.config.ext_addr),
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(
            self.alloc_nwk_frame_counter()?,
            self.config.ext_addr,
            self.config.network_key_seq_num,
        );
        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let nwk_len =
            encrypt_nwk_frame_into(&nwk_hdr, &aux, payload, &self.nwk_cipher, &mut nwk_buf)?;
        if dst_addr == NWK_BROADCAST_ALL {
            self.buffer_broadcast_for_sleepy_children(
                COORDINATOR_SHORT_ADDR,
                &nwk_buf[..nwk_len],
                now_us,
            );
        }
        let spinel_len =
            self.wrap_mac_data_spinel_into(MAC_BROADCAST_ADDR, false, &nwk_buf[..nwk_len], out)?;
        self.last_coord_bcast_us = Some(now_us);
        // Zigbee PRO 05-3474-23 §3.6.6: passive-ACK only applies to multi-hop broadcasts
        // (radius > 1); single-hop broadcasts like Link Status (radius == 1) and dedicated
        // NWK commands (Link Status / Route Request) are never passive-ACK retried.
        let is_dedicated_nwk_cmd = is_nwk_command
            && matches!(
                payload.first(),
                Some(&NWK_CMD_LINK_STATUS | &NWK_CMD_ROUTE_REQUEST)
            );
        if record_passive_ack
            && self.config.passive_ack_retries > 0
            && dst_addr >= 0xFFF8
            && nwk_hdr.radius > 1
            && !is_dedicated_nwk_cmd
        {
            let expected_relayers = self.collect_expected_passive_ack_relayers(None, None);
            let quorum_remaining = expected_relayers.len().min(3) as u8;
            if !expected_relayers.is_empty() {
                self.register_pending_passive_ack(
                    nwk_hdr,
                    payload.to_vec(),
                    expected_relayers,
                    quorum_remaining,
                    now_us,
                );
            }
        }
        Ok(spinel_len)
    }

    #[inline(never)]
    pub(in crate::host) fn build_broadcast_spinel_into(
        &mut self,
        bcast: &BroadcastTx,
        now_us: u64,
        record_passive_ack: bool,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        self.build_broadcast_parts_spinel_into(
            bcast.dst_addr,
            bcast.radius,
            bcast.is_nwk_command,
            &bcast.payload,
            now_us,
            record_passive_ack,
            out,
        )
    }

    /// Record an overheard neighbor router rebroadcast for `(src_addr, nwk_seq)` and cancel
    /// pending §3.6.6 passive-ACK retries once a quorum of `min(3, initial_expected_count)`
    /// router neighbors have been overheard rebroadcasting.
    pub(in crate::host) fn cancel_broadcast_passive_ack(
        &mut self,
        src_addr: u16,
        nwk_seq: u8,
        relayer_short: u16,
    ) {
        self.pending_passive_acks.retain_mut(|p| {
            if p.nwk_hdr.src_addr == src_addr && p.nwk_hdr.seq_num == nwk_seq {
                let before = p.expected_relayers.len();
                p.expected_relayers.retain(|&s| s != relayer_short);
                if p.expected_relayers.len() < before {
                    p.quorum_remaining = p.quorum_remaining.saturating_sub(1);
                }
                p.quorum_remaining > 0 && !p.expected_relayers.is_empty()
            } else {
                true
            }
        });
        for d in &mut self.delayed_broadcast_relays {
            if d.nwk_hdr.src_addr == src_addr && d.nwk_hdr.seq_num == nwk_seq {
                let before = d.expected_relayers.len();
                d.expected_relayers.retain(|&s| s != relayer_short);
                if d.expected_relayers.len() < before {
                    d.quorum_remaining = d.quorum_remaining.saturating_sub(1);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "vendor-quirks")]
    #[test]
    fn zh3_trusted_sender_rapid_presses_beyond_6_accepted_with_dedup_and_bounded_footprint() {
        let mut btt = IncomingBtt::new();
        let src = 0x1234;
        let ieee = 0x0015_8D00_0000_1234;

        // 1..=16 rapid unique presses within 9 s are all accepted.
        for seq in 1u8..=MAX_INCOMING_BTT_TRUSTED_PER_SRC as u8 {
            assert!(
                btt.record(src, ieee, seq, true, 1_000 + u64::from(seq) * 10_000),
                "trusted unique seq={seq} must be accepted"
            );
        }
        assert_eq!(btt.entries.len(), MAX_INCOMING_BTT_TRUSTED_PER_SRC);

        // Duplicates of any active seq in 1..=16 are still rejected.
        for seq in 1u8..=MAX_INCOMING_BTT_TRUSTED_PER_SRC as u8 {
            assert!(
                !btt.record(src, ieee, seq, true, 500_000),
                "duplicate trusted seq={seq} within 9 s must be rejected"
            );
        }

        // Presses 17..=24 are also accepted by evicting the oldest entry for the same src,
        // keeping footprint strictly bounded at MAX_INCOMING_BTT_TRUSTED_PER_SRC (16).
        for seq in (MAX_INCOMING_BTT_TRUSTED_PER_SRC as u8 + 1)..=24 {
            assert!(
                btt.record(src, ieee, seq, true, 1_000_000 + u64::from(seq) * 10_000),
                "trusted unique seq={seq} beyond 16 must evict oldest for same src and be accepted"
            );
            assert_eq!(btt.entries.len(), MAX_INCOMING_BTT_TRUSTED_PER_SRC);
        }

        // Most recent 16 sequences (9..=24) remain deduplicated.
        for seq in 9u8..=24 {
            assert!(
                !btt.record(src, ieee, seq, true, 2_000_000),
                "recent trusted seq={seq} must remain deduplicated"
            );
        }

        // Another trusted sender is never starved.
        assert!(btt.record(0x5678, 0x0015_8D00_0000_5678, 1, true, 2_000_000));
    }

    #[test]
    fn zh3_untrusted_sender_remains_strictly_capped() {
        let mut btt = IncomingBtt::new();
        let src = 0x2222;
        let trusted_ieee = 0x0015_8D00_0000_2222;
        let untrusted_ieee = 0x0015_8D00_DEAD_2222;

        // 4 trusted entries on src, then untrusted can only fill up to MAX_INCOMING_BTT_PER_SRC (6).
        for seq in 1u8..=4 {
            assert!(btt.record(src, trusted_ieee, seq, true, 1_000 + u64::from(seq) * 100));
        }
        assert!(btt.record(src, untrusted_ieee, 10, false, 2_000));
        assert!(btt.record(src, untrusted_ieee, 11, false, 2_100));
        assert!(
            !btt.record(src, untrusted_ieee, 12, false, 2_200),
            "untrusted sender must still be capped at MAX_INCOMING_BTT_PER_SRC"
        );
    }
}
