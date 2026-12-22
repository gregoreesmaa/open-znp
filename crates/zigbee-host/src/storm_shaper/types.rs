// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared types, constants, compact tables, and ZCL/broadcast classifiers for [StormShaper].
#![cfg_attr(not(feature = "multipan-shaper"), allow(dead_code))]

use alloc::boxed::Box;
use alloc::vec::Vec;

use zeroize::Zeroize;

#[cfg(feature = "multipan-shaper")]
use crate::aps_zcl::{
    ApsDeliveryMode, ApsFrameType, ApsHeader, CLUSTER_COLOR_CONTROL, CLUSTER_LEVEL_CONTROL,
    CLUSTER_ON_OFF, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
};
use crate::host::SmallSortedMap;
#[cfg(feature = "multipan-shaper")]
use crate::nwk::{NWK_CMD_LINK_STATUS, NWK_CMD_ROUTE_REQUEST};

#[cfg(feature = "multipan-shaper")]
use super::StormShaper;

/// Default TTL for cached light On/Off states used in command deduplication (`1_000_000` us = 1 s).
///
/// Bounded to 1 s (down from 30 s) so user retries after a missed unacknowledged groupcast or
/// out-of-band wall-switch / direct RODRET toggle are never silently swallowed for tens of seconds,
/// while short burst duplicates remain deduplicated. Set `state_ttl_us = 0` to disable state-based
/// deduplication completely.
pub const DEFAULT_STATE_TTL_US: u64 = 1_000_000;
/// Maximum payload length stored inline in [`InlinePayload`] without heap allocation (`128` bytes
/// covers all unfragmented 802.15.4 / Zigbee APS & ZCL frames).
pub const INLINE_PAYLOAD_CAP: usize = 128;
/// Maximum number of cached light On/Off states retained in `known_light_states`.
pub const MAX_KNOWN_LIGHT_STATES: usize = 256;
/// Default initial delay after a Groupcast before sending the first verification probe (`150_000` us = 150 ms).
pub const DEFAULT_VERIFICATION_DELAY_US: u64 = 150_000;
/// Default stagger interval between consecutive member verification probes (`25_000` us = 25 ms).
pub const DEFAULT_VERIFICATION_STAGGER_US: u64 = 25_000;
/// Maximum time to wait for a ZCL `ReadAttributesResponse` after a verification probe's APS ACK
/// before expiring the stale `PendingVerification` entry (`2_000_000` us = 2 s).
pub const DEFAULT_VERIFICATION_TIMEOUT_US: u64 = 2_000_000;
/// Zigbee PRO `05-3474` §3.6.5 Broadcast Transaction Table delivery window (`9_000_000` us = 9 s).
pub const BTT_WINDOW_US: u64 = 9_000_000;
/// Maximum coordinator multi-hop broadcasts permitted within any 9 s BTT window
/// (leaves >= 2 of 9 minimum router BTT slots free for mesh RREQs).
pub const BTT_MAX_ACTIVE: usize = 7;
/// Radio-spacing guard for 1-hop `Link Status` broadcasts (`50_000` us = 50 ms).
pub const LINK_STATUS_SPACING_US: u64 = 50_000;
/// Minimum spacing for priority `Off`/`On` groupcasts (`250_000` us = 250 ms).
pub const PRIORITY_BCAST_SPACING_US: u64 = 250_000;
/// Fast-path spacing for priority `Off`/`On` groupcasts when `active_in_9s < 3`
/// (`40_000` us = 40 ms).
pub const PRIORITY_BCAST_FAST_SPACING_US: u64 = 40_000;
/// Maximum fast CCA backoff retries per in-flight unicast without burning APS retries.
pub const MAX_FAST_CCA_RETRIES: u8 = 2;
/// Gear 1 spacing for interactive `Level`/`Color` groupcasts when `active_in_9s < 4`
/// (`550_000` us = 550 ms, strictly above Zigbee PRO's 500 ms `nwkPassiveAckTimeout`).
pub const INTERACTIVE_GEAR1_SPACING_US: u64 = 550_000;
/// Gear 2 spacing for sustained interactive `Level`/`Color` drags when `active_in_9s` is 4 or 5
/// (`1_200_000` us = 1.2 s).
pub const INTERACTIVE_GEAR2_SPACING_US: u64 = 1_200_000;
/// Finger-lift idle threshold before borrowing Slot 7 at `active_in_9s == 6` (`400_000` us = 400 ms).
pub const INTERACTIVE_SETTLE_IDLE_US: u64 = 400_000;
/// Maximum active BTT entries allowed for general/maintenance multi-hop broadcasts (`< 5`).
pub const GENERAL_BCAST_MAX_ACTIVE: usize = 5;
/// Minimum spacing for general/maintenance multi-hop broadcasts (`550_000` us = 550 ms).
pub const GENERAL_BCAST_SPACING_US: u64 = 550_000;
/// Maximum concurrent in-flight ACK-tracked unicasts in [`StormShaper`]
/// (`32` in full mode, `16` in `tables-128`).
#[cfg(all(feature = "tables-128", not(feature = "tables-256")))]
pub const STORM_SHAPER_MAX_IN_FLIGHT: usize = 16;
/// Maximum concurrent in-flight ACK-tracked unicasts in [`StormShaper`]
/// (`32` in full mode, `16` in `tables-128`).
#[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
pub const STORM_SHAPER_MAX_IN_FLIGHT: usize = 32;

/// Configuration for [`StormShaper`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StormShaperConfig {
    /// Coalescing window for multi-bulb `OnOff` bursts in microseconds (default: `25_000` us = 25 ms).
    pub coalesce_window_us: u64,
    /// Minimum pacing gap between consecutive unicast transmissions in microseconds (default: `6_000` us = 6 ms).
    pub unicast_pacing_us: u64,
    /// APS ACK timeout before retrying a unicast in microseconds (default: `750_000` us = 750 ms).
    // EDGE-CASE: Intentional 750 ms low-latency home-mesh default vs Zigbee PRO 05-3474-23
    // §2.2.7.1 1.6 s `apscAckWaitDuration` so retry recovery completes rapidly on local meshes;
    // callers with deeper or higher-latency meshes can raise `aps_ack_timeout_us` to 1_600_000.
    pub aps_ack_timeout_us: u64,
    /// Maximum number of APS unicast retries after initial transmission (default: `3`).
    pub max_aps_retries: u8,
    /// Maximum queued NWK broadcasts awaiting BTT slots.
    pub max_broadcast_queue: usize,
    /// Maximum queued paced unicasts.
    pub max_unicast_queue: usize,
    /// Time-to-live for cached light states used in command deduplication in microseconds
    /// (default: `1_000_000` us = 1 s; `0` disables state-based deduplication).
    pub state_ttl_us: u64,
    /// When `true`, emitting an APS Groupcast `On`/`Off` schedules staggered unicast
    /// ZCL `ReadAttributes(OnOff)` verification probes for each group member (default: `false`).
    pub verification_sweep_enabled: bool,
    /// Delay after a Groupcast before the first verification probe is due in microseconds
    /// (default: `150_000` us = 150 ms).
    pub verification_delay_us: u64,
    /// Stagger spacing between consecutive member verification probes in microseconds
    /// (default: `25_000` us = 25 ms).
    pub verification_stagger_us: u64,
}

impl Default for StormShaperConfig {
    fn default() -> Self {
        Self {
            coalesce_window_us: 25_000,
            unicast_pacing_us: 6_000,
            // EDGE-CASE: Intentional 750 ms low-latency home-mesh default vs Zigbee PRO
            // 05-3474-23 §2.2.7.1 1.6 s `apscAckWaitDuration`.
            aps_ack_timeout_us: 750_000,
            max_aps_retries: 3,
            max_broadcast_queue: 16,
            max_unicast_queue: 64,
            state_ttl_us: DEFAULT_STATE_TTL_US,
            verification_sweep_enabled: false,
            verification_delay_us: DEFAULT_VERIFICATION_DELAY_US,
            verification_stagger_us: DEFAULT_VERIFICATION_STAGGER_US,
        }
    }
}

/// Compact inline-first payload buffer for [`UnicastTx`].
///
/// Stores up to [`INLINE_PAYLOAD_CAP`] (`128`) bytes inline with zero heap allocation
/// (covering 100% of unfragmented 802.15.4 / Zigbee APS & ZCL frames) and falls back
/// losslessly to `Vec<u8>` for oversized payloads.
#[derive(Clone)]
pub enum InlinePayload {
    Inline {
        len: u8,
        buf: [u8; INLINE_PAYLOAD_CAP],
    },
    Heap(Vec<u8>),
}

impl InlinePayload {
    /// Create an empty inline payload without allocating.
    #[inline]
    pub const fn new() -> Self {
        Self::Inline {
            len: 0,
            buf: [0u8; INLINE_PAYLOAD_CAP],
        }
    }

    /// Construct from a byte slice, storing inline when `bytes.len() <= INLINE_PAYLOAD_CAP`.
    #[inline]
    pub fn from_slice(bytes: &[u8]) -> Self {
        if bytes.len() <= INLINE_PAYLOAD_CAP {
            let mut buf = [0u8; INLINE_PAYLOAD_CAP];
            buf[..bytes.len()].copy_from_slice(bytes);
            Self::Inline {
                len: bytes.len() as u8,
                buf,
            }
        } else {
            Self::Heap(bytes.to_vec())
        }
    }

    /// Borrow the payload bytes as a slice.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { len, buf } => &buf[..usize::from(*len).min(INLINE_PAYLOAD_CAP)],
            Self::Heap(v) => v.as_slice(),
        }
    }

    /// Returns `true` when the payload is stored inline without a heap allocation.
    #[inline]
    pub const fn is_inline(&self) -> bool {
        matches!(self, Self::Inline { .. })
    }
}

impl Default for InlinePayload {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl core::ops::Deref for InlinePayload {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[u8]> for InlinePayload {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl core::fmt::Debug for InlinePayload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.as_slice().fmt(f)
    }
}

impl PartialEq for InlinePayload {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for InlinePayload {}

impl PartialEq<Vec<u8>> for InlinePayload {
    #[inline]
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl PartialEq<InlinePayload> for Vec<u8> {
    #[inline]
    fn eq(&self, other: &InlinePayload) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl PartialEq<[u8]> for InlinePayload {
    #[inline]
    fn eq(&self, other: &[u8]) -> bool {
        self.as_slice() == other
    }
}

impl PartialEq<InlinePayload> for [u8] {
    #[inline]
    fn eq(&self, other: &InlinePayload) -> bool {
        self == other.as_slice()
    }
}

impl PartialEq<&[u8]> for InlinePayload {
    #[inline]
    fn eq(&self, other: &&[u8]) -> bool {
        self.as_slice() == *other
    }
}

impl PartialEq<InlinePayload> for &[u8] {
    #[inline]
    fn eq(&self, other: &InlinePayload) -> bool {
        *self == other.as_slice()
    }
}

impl<const N: usize> PartialEq<[u8; N]> for InlinePayload {
    #[inline]
    fn eq(&self, other: &[u8; N]) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<const N: usize> PartialEq<InlinePayload> for [u8; N] {
    #[inline]
    fn eq(&self, other: &InlinePayload) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<const N: usize> PartialEq<&[u8; N]> for InlinePayload {
    #[inline]
    fn eq(&self, other: &&[u8; N]) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<const N: usize> PartialEq<InlinePayload> for &[u8; N] {
    #[inline]
    fn eq(&self, other: &InlinePayload) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl From<&[u8]> for InlinePayload {
    #[inline]
    fn from(bytes: &[u8]) -> Self {
        Self::from_slice(bytes)
    }
}

impl<const N: usize> From<[u8; N]> for InlinePayload {
    #[inline]
    fn from(bytes: [u8; N]) -> Self {
        Self::from_slice(&bytes)
    }
}

impl<const N: usize> From<&[u8; N]> for InlinePayload {
    #[inline]
    fn from(bytes: &[u8; N]) -> Self {
        Self::from_slice(bytes)
    }
}

impl From<Vec<u8>> for InlinePayload {
    #[inline]
    fn from(v: Vec<u8>) -> Self {
        if v.len() <= INLINE_PAYLOAD_CAP {
            Self::from_slice(&v)
        } else {
            Self::Heap(v)
        }
    }
}

impl From<InlinePayload> for Vec<u8> {
    #[inline]
    fn from(p: InlinePayload) -> Self {
        match p {
            InlinePayload::Inline { len, buf } => {
                buf[..usize::from(len).min(INLINE_PAYLOAD_CAP)].to_vec()
            }
            InlinePayload::Heap(v) => v,
        }
    }
}

/// A queued or in-flight APS unicast request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnicastTx {
    pub dst_addr: u16,
    pub dst_ep: u8,
    pub src_ep: u8,
    pub cluster_id: u16,
    pub profile_id: u16,
    pub aps_counter: u8,
    pub ack_request: bool,
    pub skip_routing: bool,
    pub radius: u8,
    pub payload: InlinePayload,
    pub retries: u8,
    pub last_tx_us: u64,
    /// Optional accelerated retry deadline (microseconds); overrides `last_tx_us + aps_ack_timeout_us`.
    pub(crate) next_retry_us: Option<u64>,
    /// Number of fast CCA backoff retries already consumed by this in-flight entry (capped at 2).
    pub(crate) cca_retries: u8,
    /// When `true`, the next scheduled retry is a fast CCA backoff retry (does not increment `retries`).
    pub(crate) pending_cca_retry: bool,
}

/// Internal wrapper pairing a queued [`UnicastTx`] with its monotonic `bcast_seq`
/// so newer unicasts never overtake older BTT-delayed APS groupcasts for the same bulb.
#[cfg(feature = "multipan-shaper")]
#[derive(Clone, Debug)]
pub(super) struct QueuedUnicast {
    pub(super) tx: UnicastTx,
    pub(super) seq: u64,
}

#[cfg(feature = "multipan-shaper")]
impl core::ops::Deref for QueuedUnicast {
    type Target = UnicastTx;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.tx
    }
}

#[cfg(feature = "multipan-shaper")]
impl core::ops::DerefMut for QueuedUnicast {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.tx
    }
}

/// A queued NWK broadcast payload (e.g., MTORR, Device_annce, or APS broadcast).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BroadcastTx {
    pub dst_addr: u16,
    pub is_nwk_command: bool,
    /// NWK hop radius (`1` for 1-hop `Link Status`, `30` for network-wide broadcasts; `0` defaults to `30`).
    pub radius: u8,
    pub payload: Vec<u8>,
}

impl Drop for BroadcastTx {
    fn drop(&mut self) {
        self.payload.zeroize();
    }
}

/// Compact cluster-specific ZCL command payload for full-group Level (`0x0008`) &
/// Color (`0x0300`) coalescing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoalescedZclCmd {
    pub cluster_id: u16,
    pub cmd_id: u8,
    pub payload: [u8; 8],
    pub payload_len: u8,
}

impl CoalescedZclCmd {
    /// Return the valid prefix of `self.payload` clamped to `self.payload.len()`.
    #[inline]
    pub fn payload_slice(&self) -> &[u8] {
        let len = usize::from(self.payload_len).min(self.payload.len());
        &self.payload[..len]
    }
}

/// Output transmission scheduled by [`StormShaper::tick`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScheduledTx {
    /// Collapsed multi-bulb APS Groupcast `OnOff` frame.
    GroupcastOnOff { group_id: u16, on: bool },
    /// Collapsed full-group APS Groupcast Level/Color ZCL frame (`disable_default_response = true`).
    GroupcastZcl {
        group_id: u16,
        src_ep: u8,
        cmd: CoalescedZclCmd,
    },
    /// Paced APS Unicast frame (initial transmission or APS retry).
    Unicast(UnicastTx),
    /// Rate-limited NWK Broadcast frame.
    Broadcast(BroadcastTx),
}

/// Zero-clone internal schedule item for [`crate::ZigbeeHost::tick`].
///
/// Unicast payloads stay owned by `StormShaper::in_flight` and are borrowed by
/// `(dst_addr, aps_counter)` key instead of cloning `UnicastTx::payload`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HostScheduledTx {
    GroupcastOnOff {
        group_id: u16,
        on: bool,
    },
    GroupcastZcl {
        group_id: u16,
        src_ep: u8,
        cmd: CoalescedZclCmd,
    },
    InFlightUnicast {
        dst_addr: u16,
        aps_counter: u8,
    },
    UnicastNoAck(UnicastTx),
    Broadcast(BroadcastTx),
    /// Trigger source-route failover for `dst_addr` (on APS retry >= 2 or TX exhaustion).
    RouteFailover(u16),
    /// Unicast exhausted all APS ACK retries (`ZApsNoAck`).
    ApsTxFailed {
        dst_addr: u16,
        aps_counter: u8,
    },
}

#[cfg(feature = "multipan-shaper")]
pub(super) trait ScheduledSink {
    fn push_groupcast(&mut self, group_id: u16, on: bool);
    fn push_groupcast_zcl(&mut self, group_id: u16, src_ep: u8, cmd: CoalescedZclCmd);
    fn push_broadcast(&mut self, tx: BroadcastTx);
    fn push_unicast_retry(&mut self, tx: &UnicastTx);
    fn push_unicast_no_ack(&mut self, tx: UnicastTx);
    fn on_route_failover(&mut self, dst_addr: u16);
    fn on_aps_tx_failed(&mut self, dst_addr: u16, aps_counter: u8);
    fn insert_and_push_unicast(
        &mut self,
        in_flight: &mut SmallSortedMap<(u16, u8), UnicastTx>,
        tx: UnicastTx,
    );
}

#[cfg(feature = "multipan-shaper")]
impl ScheduledSink for Vec<ScheduledTx> {
    #[inline]
    fn push_groupcast(&mut self, group_id: u16, on: bool) {
        self.push(ScheduledTx::GroupcastOnOff { group_id, on });
    }

    #[inline]
    fn push_groupcast_zcl(&mut self, group_id: u16, src_ep: u8, cmd: CoalescedZclCmd) {
        self.push(ScheduledTx::GroupcastZcl {
            group_id,
            src_ep,
            cmd,
        });
    }

    #[inline]
    fn push_broadcast(&mut self, tx: BroadcastTx) {
        self.push(ScheduledTx::Broadcast(tx));
    }

    #[inline]
    fn push_unicast_retry(&mut self, tx: &UnicastTx) {
        self.push(ScheduledTx::Unicast(tx.clone()));
    }

    #[inline]
    fn push_unicast_no_ack(&mut self, tx: UnicastTx) {
        self.push(ScheduledTx::Unicast(tx));
    }

    #[inline]
    fn on_route_failover(&mut self, _dst_addr: u16) {}

    #[inline]
    fn on_aps_tx_failed(&mut self, _dst_addr: u16, _aps_counter: u8) {}

    #[inline]
    fn insert_and_push_unicast(
        &mut self,
        in_flight: &mut SmallSortedMap<(u16, u8), UnicastTx>,
        tx: UnicastTx,
    ) {
        in_flight.insert((tx.dst_addr, tx.aps_counter), tx.clone());
        self.push(ScheduledTx::Unicast(tx));
    }
}

#[cfg(feature = "multipan-shaper")]
impl ScheduledSink for Vec<HostScheduledTx> {
    #[inline]
    fn push_groupcast(&mut self, group_id: u16, on: bool) {
        self.push(HostScheduledTx::GroupcastOnOff { group_id, on });
    }

    #[inline]
    fn push_groupcast_zcl(&mut self, group_id: u16, src_ep: u8, cmd: CoalescedZclCmd) {
        self.push(HostScheduledTx::GroupcastZcl {
            group_id,
            src_ep,
            cmd,
        });
    }

    #[inline]
    fn push_broadcast(&mut self, tx: BroadcastTx) {
        self.push(HostScheduledTx::Broadcast(tx));
    }

    #[inline]
    fn push_unicast_retry(&mut self, tx: &UnicastTx) {
        self.push(HostScheduledTx::InFlightUnicast {
            dst_addr: tx.dst_addr,
            aps_counter: tx.aps_counter,
        });
    }

    #[inline]
    fn push_unicast_no_ack(&mut self, tx: UnicastTx) {
        self.push(HostScheduledTx::UnicastNoAck(tx));
    }

    #[inline]
    fn on_route_failover(&mut self, dst_addr: u16) {
        self.push(HostScheduledTx::RouteFailover(dst_addr));
    }

    #[inline]
    fn on_aps_tx_failed(&mut self, dst_addr: u16, aps_counter: u8) {
        self.push(HostScheduledTx::ApsTxFailed {
            dst_addr,
            aps_counter,
        });
    }

    #[inline]
    fn insert_and_push_unicast(
        &mut self,
        in_flight: &mut SmallSortedMap<(u16, u8), UnicastTx>,
        tx: UnicastTx,
    ) {
        let dst_addr = tx.dst_addr;
        let aps_counter = tx.aps_counter;
        in_flight.insert((dst_addr, aps_counter), tx);
        self.push(HostScheduledTx::InFlightUnicast {
            dst_addr,
            aps_counter,
        });
    }
}

/// Telemetry counters for [`StormShaper`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StormShaperStats {
    pub coalesced_groupcasts: u64,
    pub coalesced_commands_saved: u64,
    pub deduped_commands: u64,
    pub broadcasts_sent: u64,
    pub broadcasts_throttled: u64,
    pub unicasts_sent: u64,
    pub aps_acks_received: u64,
    pub aps_retries_sent: u64,
    pub aps_tx_failures: u64,
    pub verification_probes_sent: u64,
    pub verification_retries_enqueued: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PendingVerification {
    pub(super) dst_addr: u16,
    pub(super) expected_on: bool,
    pub(super) due_at_us: u64,
    pub(super) probe_sent: bool,
    pub(super) probe_sent_at_us: u64,
    pub(super) probe_aps_counter: Option<u8>,
}

/// Orthogonal color axes in ZCL Color Control (`0x0300`, `07-5123-08` §5.2.2.3 Table 5.13,
/// PDF pp. 384–390):
/// - `Hue` (`Move to Hue` `0x00`) modifies Hue only and MUST NOT overwrite `Saturation`.
/// - `Saturation` (`Move to Saturation` `0x03`) modifies Saturation only and MUST NOT overwrite `Hue`.
/// - `Full` (`Move to Hue and Saturation` `0x06`, `Move to Color` `0x07`,
///   `Move to Color Temperature` `0x0A`) specifies complete chromaticity and supersedes any
///   earlier color command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ColorSubKind {
    Hue,
    Saturation,
    Full,
}

impl ColorSubKind {
    #[inline]
    pub(super) fn from_cmd_id(cmd_id: u8) -> Option<Self> {
        match cmd_id {
            0x00 => Some(Self::Hue),
            0x03 => Some(Self::Saturation),
            0x06 | 0x07 | 0x0A => Some(Self::Full),
            _ => None,
        }
    }

    #[inline]
    pub(super) fn supersedes(self, existing: Self) -> bool {
        match self {
            Self::Hue => existing == Self::Hue,
            Self::Saturation => existing == Self::Saturation,
            Self::Full => true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GroupcastKind {
    /// `OnOff::Off` (`0x00`), `OnOff::OffWithEffect` (`0x40`), or `MoveToLevelWithOnOff(level == 0)`.
    Off,
    /// `OnOff::On` (`0x01`).
    On,
    /// `MoveToLevel` (`0x00`) or `MoveToLevelWithOnOff` (`0x04`, `level > 0`).
    Level { with_on_off: bool },
    /// Absolute `ColorControl` (`0x00` Hue, `0x03` Saturation, or `0x06 | 0x07 | 0x0A` Full).
    Color(ColorSubKind),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CoalescedGroupcastPayload {
    OnOff { on: bool },
    Zcl { src_ep: u8, cmd: CoalescedZclCmd },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct QueuedGroupcast {
    pub(super) group_id: u16,
    pub(super) payload: CoalescedGroupcastPayload,
    pub(super) class: BroadcastClass,
    pub(super) kind: GroupcastKind,
    pub(super) enqueued_at_us: u64,
    pub(super) throttled_counted: bool,
    pub(super) seq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct GroupcastSemantics {
    pub(super) group_id: u16,
    pub(super) kind: GroupcastKind,
}

impl GroupcastSemantics {
    #[inline]
    pub(super) fn is_priority(self) -> bool {
        matches!(self.kind, GroupcastKind::Off | GroupcastKind::On)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BroadcastClass {
    /// 1-hop `Link Status` (`radius == 1`): exempt from the 9 s BTT sliding window.
    LinkStatus1Hop,
    /// Priority `Off`/`On` groupcast (has access to reserved Slot 7, 250 ms spacing).
    Priority,
    /// Interactive `Level`/`Color` groupcast (Two-Gear 550 ms / 1.2 s + 400 ms settle on Slot 7).
    Interactive,
    /// General/maintenance multi-hop broadcast (`MTORR`, `PermitJoin`, relative cmds, etc.; `< 5` in 9 s).
    General,
}

#[derive(Clone, Debug)]
pub(super) struct QueuedBroadcast {
    pub(super) tx: BroadcastTx,
    pub(super) class: BroadcastClass,
    pub(super) groupcast: Option<GroupcastSemantics>,
    /// Non-coalesceable state-mutating groupcast `(group_id, expected_on)`:
    /// `Some(true)` for `OnWithRecallGlobalScene`/`OnWithTimedOff` (`0x41`/`0x42`),
    /// `None` for `Toggle` (`0x02`) or `MoveWithOnOff`/`StepWithOnOff` (`0x05`/`0x06`).
    pub(super) group_state_mutation: Option<(u16, Option<bool>)>,
    /// Cached group ID for any non-coalesceable APS groupcast (`groupcast.is_none()`),
    /// computed once at enqueue time so barrier checks never re-parse `ApsHeader`.
    pub(super) non_coalesceable_group_id: Option<u16>,
    /// Cached APS counter for non-NWK-command broadcasts/groupcasts, parsed once at enqueue time
    /// so superseded/canceled broadcasts resolve `pending_non_ack_af_confirms` immediately.
    pub(super) aps_counter: Option<u8>,
    pub(super) enqueued_at_us: Option<u64>,
    pub(super) throttled_counted: bool,
    pub(super) seq: u64,
}

impl QueuedBroadcast {
    #[inline]
    pub(super) fn group_barrier_id(&self) -> Option<u16> {
        self.group_state_mutation
            .map(|(gid, _)| gid)
            .or(self.non_coalesceable_group_id)
    }

    #[inline]
    pub(super) fn is_group_barrier_for(&self, target_gid: u16) -> bool {
        self.group_state_mutation
            .is_some_and(|(gid, _)| gid == target_gid)
            || self.non_coalesceable_group_id == Some(target_gid)
    }

    #[inline]
    pub(super) fn target_group_id(&self) -> Option<u16> {
        self.groupcast
            .map(|sem| sem.group_id)
            .or_else(|| self.group_barrier_id())
    }
}

/// Compact inline list of group IDs a bulb belongs to (16 bytes via boxed heap spill).
/// Avoids heap allocation and keeps `member_to_groups` cache-compact for the common case of
/// `<= 4` groups per bulb.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::box_collection)] // Intentional: keeps SmallGroupList at 16B instead of 24B for cache density.
pub(crate) enum SmallGroupList {
    Inline { len: u8, buf: [u16; 4] },
    Heap(Box<Vec<u16>>),
}

impl Default for SmallGroupList {
    #[inline]
    fn default() -> Self {
        Self::Inline {
            len: 0,
            buf: [0; 4],
        }
    }
}

impl SmallGroupList {
    #[inline]
    pub(crate) fn as_slice(&self) -> &[u16] {
        match self {
            Self::Inline { len, buf } => &buf[..usize::from(*len)],
            Self::Heap(v) => v.as_slice(),
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        match self {
            Self::Inline { len, .. } => *len == 0,
            Self::Heap(v) => v.is_empty(),
        }
    }

    pub(crate) fn push(&mut self, gid: u16) {
        match self {
            Self::Inline { len, buf } => {
                let idx = usize::from(*len);
                if idx < buf.len() {
                    buf[idx] = gid;
                    *len += 1;
                } else {
                    let mut v = Vec::with_capacity(8);
                    v.extend_from_slice(&buf[..]);
                    v.push(gid);
                    *self = Self::Heap(Box::new(v));
                }
            }
            Self::Heap(v) => v.push(gid),
        }
    }

    pub(crate) fn retain_not(&mut self, gid: u16) {
        match self {
            Self::Inline { len, buf } => {
                let mut write = 0usize;
                let count = usize::from(*len);
                for read in 0..count {
                    if buf[read] != gid {
                        buf[write] = buf[read];
                        write += 1;
                    }
                }
                buf[write..count].fill(0);
                *len = write as u8;
            }
            Self::Heap(v) => {
                v.retain(|&g| g != gid);
                if v.len() <= 4 {
                    let mut buf = [0u16; 4];
                    let len = v.len() as u8;
                    buf[..v.len()].copy_from_slice(v);
                    *self = Self::Inline { len, buf };
                }
            }
        }
    }
}

/// Small inline open-addressed map for pending `OnOff` commands in the current coalescing window.
///
/// Handles up to 32 distinct lights in a 64-slot L1-resident table with O(N) drain/reset,
/// automatically spilling to `Vec<(u16, bool)>` if a single window exceeds 32 lights.
#[derive(Clone, Debug)]
pub(crate) struct PendingOnOffMap {
    keys: [u16; 64],
    /// `0` = empty, `1` = Off, `2` = On, `3` = tombstone.
    pub(crate) states: [u8; 64],
    occupied: [u8; 32],
    pub(crate) occupied_len: usize,
    pub(crate) active_len: usize,
    pub(crate) overflow: Vec<(u16, bool)>,
}

impl Default for PendingOnOffMap {
    fn default() -> Self {
        Self {
            keys: [0; 64],
            states: [0; 64],
            occupied: [0; 32],
            occupied_len: 0,
            active_len: 0,
            overflow: Vec::new(),
        }
    }
}

impl PendingOnOffMap {
    #[inline]
    fn slot_for(addr: u16) -> usize {
        (addr.wrapping_mul(40503) >> 10) as usize & 63
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.active_len == 0 && self.overflow.is_empty()
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        if !self.overflow.is_empty() {
            self.overflow.len()
        } else {
            self.active_len
        }
    }

    fn insert_overflow(&mut self, addr: u16, on: bool) -> bool {
        if let Some(entry) = self.overflow.iter_mut().find(|(k, _)| *k == addr) {
            entry.1 = on;
            true
        } else {
            self.overflow.push((addr, on));
            false
        }
    }

    #[inline]
    pub(crate) fn insert(&mut self, addr: u16, on: bool) -> bool {
        if !self.overflow.is_empty() {
            return self.insert_overflow(addr, on);
        }
        let val = if on { 2 } else { 1 };
        let mut slot = Self::slot_for(addr);
        let mut first_tombstone: Option<usize> = None;
        loop {
            let st = self.states[slot];
            if st == 0 {
                if let Some(ts) = first_tombstone {
                    self.keys[ts] = addr;
                    self.states[ts] = val;
                    self.active_len += 1;
                    return false;
                }
                if self.occupied_len == 32 {
                    self.spill_to_overflow();
                    return self.insert_overflow(addr, on);
                }
                self.keys[slot] = addr;
                self.states[slot] = val;
                self.occupied[self.occupied_len] = slot as u8;
                self.occupied_len += 1;
                self.active_len += 1;
                return false;
            }
            if st == 3 {
                if first_tombstone.is_none() {
                    first_tombstone = Some(slot);
                }
            } else if self.keys[slot] == addr {
                self.states[slot] = val;
                return true;
            }
            slot = (slot + 1) & 63;
        }
    }

    pub(crate) fn remove_if_off(&mut self, addr: u16) -> bool {
        if !self.overflow.is_empty() {
            if let Some(pos) = self.overflow.iter().position(|&(k, on)| k == addr && !on) {
                self.overflow.swap_remove(pos);
                return true;
            }
            return false;
        }
        if self.active_len == 0 {
            return false;
        }
        let mut slot = Self::slot_for(addr);
        loop {
            let st = self.states[slot];
            if st == 0 {
                return false;
            }
            if st != 3 && self.keys[slot] == addr {
                if st == 1 {
                    self.states[slot] = 3;
                    self.active_len -= 1;
                    if self.active_len == 0 {
                        for &occ_slot in &self.occupied[..self.occupied_len] {
                            self.states[usize::from(occ_slot)] = 0;
                        }
                        self.occupied_len = 0;
                    }
                    return true;
                }
                return false;
            }
            slot = (slot + 1) & 63;
        }
    }

    pub(crate) fn remove(&mut self, addr: u16) {
        if !self.overflow.is_empty() {
            if let Some(pos) = self.overflow.iter().position(|(k, _)| *k == addr) {
                self.overflow.swap_remove(pos);
            }
            return;
        }
        if self.active_len == 0 {
            return;
        }
        let mut slot = Self::slot_for(addr);
        loop {
            let st = self.states[slot];
            if st == 0 {
                return;
            }
            if st != 3 && self.keys[slot] == addr {
                self.states[slot] = 3;
                self.active_len -= 1;
                if self.active_len == 0 {
                    for &occ_slot in &self.occupied[..self.occupied_len] {
                        self.states[usize::from(occ_slot)] = 0;
                    }
                    self.occupied_len = 0;
                }
                return;
            }
            slot = (slot + 1) & 63;
        }
    }

    #[cold]
    fn spill_to_overflow(&mut self) {
        self.overflow.reserve(self.active_len + 1);
        for &slot in &self.occupied[..self.occupied_len] {
            let idx = usize::from(slot);
            let st = self.states[idx];
            self.states[idx] = 0;
            if st == 2 {
                self.overflow.push((self.keys[idx], true));
            } else if st == 1 {
                self.overflow.push((self.keys[idx], false));
            }
        }
        self.occupied_len = 0;
        self.active_len = 0;
    }

    #[inline]
    pub(super) fn drain_split(&mut self, off_out: &mut Vec<u16>, on_out: &mut Vec<u16>) {
        if !self.overflow.is_empty() {
            for (addr, on) in self.overflow.drain(..) {
                if on {
                    on_out.push(addr);
                } else {
                    off_out.push(addr);
                }
            }
            return;
        }
        for &slot in &self.occupied[..self.occupied_len] {
            let idx = usize::from(slot);
            let st = self.states[idx];
            self.states[idx] = 0;
            if st == 2 {
                on_out.push(self.keys[idx]);
            } else if st == 1 {
                off_out.push(self.keys[idx]);
            }
        }
        self.occupied_len = 0;
        self.active_len = 0;
    }
}

/// O(T + M) in-place sorted difference: removes all elements in sorted `to_remove`
/// from sorted `targets`, preserving sorted order with zero allocations.
pub(super) fn remove_sorted_in_place(targets: &mut Vec<u16>, to_remove: &[u16]) {
    let mut write = 0;
    let mut ri = 0;
    for read in 0..targets.len() {
        let t = targets[read];
        while ri < to_remove.len() && to_remove[ri] < t {
            ri += 1;
        }
        if ri < to_remove.len() && to_remove[ri] == t {
            ri += 1;
        } else {
            targets[write] = t;
            write += 1;
        }
    }
    targets.truncate(write);
}

/// Unified confirm notification for a canceled, superseded, buffered, or failed TX
/// inside [`StormShaper`] (or host-side sleepy-child indirect diversion).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanceledTxConfirm {
    pub is_ack: bool,
    pub is_broadcast: bool,
    pub dst_addr: u16,
    pub aps_counter: u8,
    pub is_superseded: bool,
}

#[inline]
pub(super) fn record_canceled_tx_confirm(
    canceled: &mut Vec<CanceledTxConfirm>,
    entry: CanceledTxConfirm,
) {
    const MAX_CANCELED_TX_CONFIRMS: usize = 256;
    if canceled.len() >= MAX_CANCELED_TX_CONFIRMS {
        canceled.remove(0);
    }
    canceled.push(entry);
}

#[inline]
pub(super) fn record_superseded_bcast_confirm(
    canceled: &mut Vec<CanceledTxConfirm>,
    aps_counter: u8,
) {
    record_canceled_tx_confirm(
        canceled,
        CanceledTxConfirm {
            is_ack: false,
            is_broadcast: true,
            dst_addr: 0,
            aps_counter,
            is_superseded: true,
        },
    );
}

/// Single-pass in-place removal of all `in_flight` entries for `addr` matching `pred` (zero heap allocs).
pub(super) fn remove_in_flight_for_addr(
    in_flight: &mut SmallSortedMap<(u16, u8), UnicastTx>,
    next_in_flight_timeout_us: &mut u64,
    canceled_tx_confirms: &mut Vec<CanceledTxConfirm>,
    is_superseded: bool,
    addr: u16,
    pred: impl Fn(&UnicastTx) -> bool,
) {
    if in_flight.is_empty() {
        return;
    }
    in_flight.retain(|&(a, _), tx| {
        if a == addr && pred(tx) {
            if tx.ack_request {
                record_canceled_tx_confirm(
                    canceled_tx_confirms,
                    CanceledTxConfirm {
                        is_ack: true,
                        is_broadcast: false,
                        dst_addr: tx.dst_addr,
                        aps_counter: tx.aps_counter,
                        is_superseded,
                    },
                );
            }
            false
        } else {
            true
        }
    });
    if in_flight.is_empty() {
        *next_in_flight_timeout_us = u64::MAX;
    }
}

/// Single-pass classification metadata derived from one `ApsHeader::parse` on an outbound
/// [`BroadcastTx`].
pub(super) struct ParsedBroadcastMeta {
    pub(super) class: BroadcastClass,
    pub(super) groupcast: Option<GroupcastSemantics>,
    pub(super) group_state_mutation: Option<(u16, Option<bool>)>,
    pub(super) non_coalesceable_group_id: Option<u16>,
    pub(super) aps_counter: Option<u8>,
}

#[cfg(feature = "multipan-shaper")]
impl StormShaper {
    #[inline]
    pub(super) fn is_level_with_on_off_cmd(tx: &UnicastTx) -> bool {
        tx.cluster_id == CLUSTER_LEVEL_CONTROL
            && tx.dst_ep == 1
            && tx.payload.len() >= 3
            && (tx.payload[0] & 0x0F) == 0x01
            && matches!(tx.payload[2], 0x04..=0x06)
    }

    #[inline]
    pub(super) fn is_uncancelled_state_mutating_tx(tx: &UnicastTx) -> bool {
        if tx.dst_ep != 1 || tx.payload.len() < 3 || (tx.payload[0] & 0x0F) != 0x01 {
            return false;
        }
        let cmd_id = tx.payload[2];
        match tx.cluster_id {
            CLUSTER_ON_OFF => {
                matches!(cmd_id, 0x00 | 0x01 | 0x02 | 0x40 | 0x41 | 0x42)
                    && !Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload)
            }
            CLUSTER_LEVEL_CONTROL => matches!(cmd_id, 0x04..=0x06),
            _ => false,
        }
    }

    #[inline]
    pub(super) fn is_state_mutating_on_off_or_level(
        cluster_id: u16,
        dst_ep: u8,
        payload: &[u8],
    ) -> bool {
        if dst_ep != 1 || payload.len() < 3 || (payload[0] & 0x0F) != 0x01 {
            return false;
        }
        let cmd_id = payload[2];
        match cluster_id {
            CLUSTER_ON_OFF => matches!(cmd_id, 0x00 | 0x01 | 0x02 | 0x40 | 0x41 | 0x42),
            CLUSTER_LEVEL_CONTROL => matches!(cmd_id, 0x04..=0x06),
            _ => false,
        }
    }

    #[inline]
    pub(super) fn is_coalesceable_actuator_cmd(cluster_id: u16, cmd_id: u8) -> bool {
        match cluster_id {
            CLUSTER_ON_OFF => matches!(cmd_id, 0x00 | 0x01 | 0x40),
            CLUSTER_LEVEL_CONTROL => matches!(cmd_id, 0x00 | 0x04),
            CLUSTER_COLOR_CONTROL => ColorSubKind::from_cmd_id(cmd_id).is_some(),
            _ => false,
        }
    }

    /// Check whether `payload` is a coalesceable absolute ZCL actuator command.
    ///
    /// Per ZCL `07-5123-08` §2.4.1.1 (Figure 2-3, PDF p. 60), §2.4.1.1.4 (PDF p. 61), and
    /// §2.5.12.2 (PDF p. 81), bit 4 (`0x10`) is `Disable Default Response`. Commands with
    /// `Disable Default Response == 0` expect a ZCL Default Response matching their TSN and
    /// MUST NOT be silently overwritten or cancelled when superseded.
    #[inline]
    pub(super) fn is_coalesceable_actuator_zcl(cluster_id: u16, payload: &[u8]) -> bool {
        // Cluster-specific (bits 0..1 = 01), non-manufacturer (bit 2 = 0),
        // client-to-server (bit 3 = 0), Disable Default Response = 1 (bit 4 = 1) => 0x11.
        if payload.len() < 3 || (payload[0] & 0x1F) != 0x11 {
            return false;
        }
        let cmd_id = payload[2];
        match cluster_id {
            CLUSTER_ON_OFF => matches!(cmd_id, 0x00 | 0x01 | 0x40),
            CLUSTER_LEVEL_CONTROL => matches!(cmd_id, 0x00 | 0x04),
            CLUSTER_COLOR_CONTROL => ColorSubKind::from_cmd_id(cmd_id).is_some(),
            _ => false,
        }
    }

    /// Return `true` if `incoming_cmd_id` semantically supersedes `existing_cmd_id` on `cluster_id`.
    ///
    /// For `ColorControl` (`0x0300`), `MoveToHue` (`0x00`) and `MoveToSaturation` (`0x03`) are
    /// orthogonal axes (`07-5123-08` §5.2.2.3.4 / §5.2.2.3.7, PDF pp. 386–390) and MUST NOT
    /// supersede each other.
    #[inline]
    pub(super) fn zcl_cmd_supersedes(
        cluster_id: u16,
        incoming_cmd_id: u8,
        existing_cmd_id: u8,
    ) -> bool {
        if cluster_id == CLUSTER_COLOR_CONTROL {
            match (
                ColorSubKind::from_cmd_id(incoming_cmd_id),
                ColorSubKind::from_cmd_id(existing_cmd_id),
            ) {
                (Some(inc), Some(ext)) => inc.supersedes(ext),
                _ => false,
            }
        } else if cluster_id == CLUSTER_LEVEL_CONTROL {
            !(incoming_cmd_id == 0x00 && existing_cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF)
        } else {
            true
        }
    }

    #[inline]
    pub(super) fn coalesceable_nwk_bcast_kind(tx: &BroadcastTx) -> Option<u8> {
        if !tx.is_nwk_command {
            return None;
        }
        match tx.payload.first().copied() {
            Some(NWK_CMD_LINK_STATUS) => Some(NWK_CMD_LINK_STATUS),
            // Coalesce MTORR (`many_to_one != 0`), NOT targeted unicast Route Request (`many_to_one == 0`).
            Some(NWK_CMD_ROUTE_REQUEST)
                if tx
                    .payload
                    .get(1)
                    .is_some_and(|&opts| ((opts >> 3) & 0x03) != 0) =>
            {
                Some(NWK_CMD_ROUTE_REQUEST)
            }
            _ => None,
        }
    }

    #[inline]
    fn is_link_status_1hop(tx: &BroadcastTx) -> bool {
        tx.is_nwk_command
            && tx.radius == 1
            && tx.payload.first().copied() == Some(NWK_CMD_LINK_STATUS)
    }

    /// Classify an outbound [`BroadcastTx`] in a single `ApsHeader::parse` pass, computing
    /// `BroadcastClass`, coalesceable `GroupcastSemantics` (only when ZCL DDR == 1),
    /// non-coalesceable group state mutation / group barrier ID, and cached `aps_counter`.
    pub(super) fn classify_aps_broadcast(tx: &BroadcastTx) -> ParsedBroadcastMeta {
        if tx.is_nwk_command {
            let class = if Self::is_link_status_1hop(tx) {
                BroadcastClass::LinkStatus1Hop
            } else {
                BroadcastClass::General
            };
            return ParsedBroadcastMeta {
                class,
                groupcast: None,
                group_state_mutation: None,
                non_coalesceable_group_id: None,
                aps_counter: None,
            };
        }
        let Ok((aps, aps_len)) = ApsHeader::parse(&tx.payload) else {
            return ParsedBroadcastMeta {
                class: BroadcastClass::General,
                groupcast: None,
                group_state_mutation: None,
                non_coalesceable_group_id: None,
                aps_counter: None,
            };
        };
        let aps_counter = Some(aps.aps_counter);
        let is_unsecured_group = aps.frame_type == ApsFrameType::Data
            && aps.delivery_mode == ApsDeliveryMode::Group
            && !aps.security;
        if !is_unsecured_group {
            return ParsedBroadcastMeta {
                class: BroadcastClass::General,
                groupcast: None,
                group_state_mutation: None,
                non_coalesceable_group_id: None,
                aps_counter,
            };
        }
        let Some(group_id) = aps.group_id else {
            return ParsedBroadcastMeta {
                class: BroadcastClass::General,
                groupcast: None,
                group_state_mutation: None,
                non_coalesceable_group_id: None,
                aps_counter,
            };
        };
        let mut groupcast_all: Option<GroupcastSemantics> = None;
        let mut ddr_set = false;
        let mut group_state_mutation: Option<(u16, Option<bool>)> = None;
        if let (Some(cluster_id), Some(zcl)) = (aps.cluster_id, tx.payload.get(aps_len..)) {
            if zcl.len() >= 3 && (zcl[0] & 0x0F) == 0x01 {
                ddr_set = (zcl[0] & 0x10) != 0;
                let cmd_id = zcl[2];
                let kind = match cluster_id {
                    CLUSTER_ON_OFF => match cmd_id {
                        0x00 | 0x40 => Some(GroupcastKind::Off),
                        0x01 => Some(GroupcastKind::On),
                        0x02 => {
                            group_state_mutation = Some((group_id, None));
                            None
                        }
                        0x41 | 0x42 => {
                            group_state_mutation = Some((group_id, Some(true)));
                            None
                        }
                        _ => None,
                    },
                    CLUSTER_LEVEL_CONTROL => match cmd_id {
                        0x00 => Some(GroupcastKind::Level { with_on_off: false }),
                        0x04 => {
                            if zcl.get(3).copied() == Some(0) {
                                Some(GroupcastKind::Off)
                            } else {
                                Some(GroupcastKind::Level { with_on_off: true })
                            }
                        }
                        0x05 | 0x06 => {
                            group_state_mutation = Some((group_id, None));
                            None
                        }
                        _ => None,
                    },
                    CLUSTER_COLOR_CONTROL => {
                        ColorSubKind::from_cmd_id(cmd_id).map(GroupcastKind::Color)
                    }
                    _ => None,
                };
                if let Some(kind) = kind {
                    groupcast_all = Some(GroupcastSemantics { group_id, kind });
                }
            }
        }
        // Per ZCL `07-5123-08` §2.4.1.1.4, groupcasts with DDR == 0 expect a Default Response
        // and MUST NOT be coalesced (still classified for BTT priority/interactive pacing).
        let groupcast = if ddr_set { groupcast_all } else { None };
        let non_coalesceable_group_id = if groupcast.is_none() {
            Some(group_id)
        } else {
            None
        };
        let group_state_mutation = if groupcast.is_none() {
            group_state_mutation.or_else(|| {
                groupcast_all.and_then(|sem| match sem.kind {
                    GroupcastKind::Off => Some((group_id, Some(false))),
                    GroupcastKind::On | GroupcastKind::Level { with_on_off: true } => {
                        Some((group_id, Some(true)))
                    }
                    GroupcastKind::Level { with_on_off: false } | GroupcastKind::Color(_) => None,
                })
            })
        } else {
            None
        };
        let class = match groupcast_all {
            Some(g) if g.is_priority() => BroadcastClass::Priority,
            Some(_) => BroadcastClass::Interactive,
            None => BroadcastClass::General,
        };
        ParsedBroadcastMeta {
            class,
            groupcast,
            group_state_mutation,
            non_coalesceable_group_id,
            aps_counter,
        }
    }
}
