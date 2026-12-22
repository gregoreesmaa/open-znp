// SPDX-License-Identifier: MIT OR Apache-2.0

//! `ZigbeeHost` Coordinator State Machine, organized into one top-level module per official
//! specification (`docs/SPEC_INDEX.md`):
//! - `zigbee_pro_05_3474` -- `05-3474-23` Rev 23.1 (`ch2_aps`, `ch3_nwk`, `ch4_security`,
//!   `annex_d_mac`).
//! - `bdb_13_0402` -- `13-0402-13` Base Device Behavior (`sec8_touchlink`, `sec10_tclk`).
//! - `zgp_14_0563` -- `14-0563-19` Green Power Basic v1.1.2 (GP stub & proxy integration).
//! - `zcl_07_5123` -- `07-5123-08` Zigbee Cluster Library Rev 8 (Ch 2 / Ch 3–5 helpers).
//! - `spinel_rcp` -- `draft-rquattle-spinel-unified-00` + `openthread-spinel.h` (`IID 1`
//!   `STREAM_RAW`, `MAC_SRC_MATCH`, Spinel RX/TX framing glue).
//! - `persist_snapshot` -- Coordinator snapshot export/restore & device table persistence.

mod bdb_13_0402;
mod persist_snapshot;
mod spinel_rcp;
#[cfg(feature = "multipan-shaper")]
mod zcl_07_5123;
#[cfg(feature = "green-power")]
mod zgp_14_0563;
mod zigbee_pro_05_3474;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use ieee802154_core::aes_ccm::Aes128;
use ieee802154_core::frame::{
    parse_frame, parse_frame_without_fcs_check, FrameError, FrameType, MAX_PSDU_LEN,
};
#[cfg(feature = "radio-spinel")]
use ieee802154_core::spinel::{Iid, SpinelCmd, SpinelError, SpinelProp};
use zeroize::{Zeroize, Zeroizing};

use self::bdb_13_0402::sec10_tclk::{TclkDiagEvent, TCLK_CIPHER_CACHE_CAP, TCLK_DIAG_RING_CAP};
use self::zigbee_pro_05_3474::annex_d_mac::IndirectTxEntry;
use self::zigbee_pro_05_3474::ch3_nwk::routing::{lqi_to_link_cost, RouteDiscoveryTable};
use crate::aps_zcl::{
    build_zdo_mgmt_permit_joining_req, ApsDeliveryMode, ApsDupTable, ApsHeader, ApsZclError,
    AttributeReport, DeviceAnnce, ReadAttributeStatusRecord, UpdateDeviceCommand, APS_DUP_TTL_US,
    ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ,
};
#[cfg(not(all(feature = "radio-direct", not(feature = "multipan-shaper"))))]
use crate::nwk::MAX_END_DEVICE_CHILDREN;
use crate::nwk::{
    is_green_power_nwk_fcf, is_interpan_nwk_fcf, NeighborEntry, NeighborTable, NwkError,
    SourceRouteCache, ZigbeeBeaconPayload, NWK_BROADCAST_ROUTERS,
};
use crate::storm_shaper::{HostScheduledTx, HostShaper, StormShaperConfig, StormShaperStats};

/// IEEE 802.15.4 MAC Command ID for Association Request (`0x01`).
pub const MAC_CMD_ASSOCIATION_REQUEST: u8 = 0x01;
/// IEEE 802.15.4 MAC Command ID for Association Response (`0x02`).
pub const MAC_CMD_ASSOCIATION_RESPONSE: u8 = 0x02;
/// IEEE 802.15.4 MAC Command ID for Disassociation Notification (`0x03`).
pub const MAC_CMD_DISASSOCIATION_NOTIFICATION: u8 = 0x03;
/// IEEE 802.15.4 MAC Command ID for Data Request (`0x04`).
pub const MAC_CMD_DATA_REQUEST: u8 = 0x04;
/// IEEE 802.15.4 MAC Command ID for Orphan Notification (`0x06`).
pub const MAC_CMD_ORPHAN_NOTIFICATION: u8 = 0x06;
/// IEEE 802.15.4 MAC Command ID for Beacon Request (`0x07`).
pub const MAC_CMD_BEACON_REQUEST: u8 = 0x07;
/// IEEE 802.15.4 MAC Command ID for Coordinator Realignment (`0x08`).
pub const MAC_CMD_COORDINATOR_REALIGNMENT: u8 = 0x08;

/// IEEE 802.15.4 MAC Association Status: Successful (`0x00`).
pub const MAC_ASSOC_STATUS_SUCCESS: u8 = 0x00;
/// IEEE 802.15.4 MAC Association Status: PAN at capacity (`0x01`).
pub const MAC_ASSOC_STATUS_PAN_AT_CAPACITY: u8 = 0x01;
/// IEEE 802.15.4 MAC Association Status: PAN access denied (`0x02`).
pub const MAC_ASSOC_STATUS_PAN_ACCESS_DENIED: u8 = 0x02;

/// IEEE 802.15.4 MAC Broadcast Short Address (`0xFFFF`).
pub const MAC_BROADCAST_ADDR: u16 = 0xFFFF;

/// Coordinator short address (`0x0000`).
pub const COORDINATOR_SHORT_ADDR: u16 = 0x0000;

/// IEEE 802.15.4 `macTransactionPersistenceTime` (7.68 s = `7_680_000` us).
///
/// Indirect TX frames unpolled past this deadline are purged and the RCP's
/// source-match entry is removed so Sleepy End Devices do not stay awake on
/// a stale Frame Pending Bit (`FPB = 1`).
pub const MAC_TRANSACTION_PERSISTENCE_TIME_US: u64 = 7_680_000;

/// Minimum cooldown between coordinator Beacon Responses when Permit-Join is closed (`100 ms`).
/// Prevents neighbor scan storms from degrading concurrent Thread traffic on the shared radio.
pub const BEACON_COOLDOWN_CLOSED_US: u64 = 100_000;

/// Minimum cooldown between coordinator Beacon Responses when Permit-Join is open (`50 ms`).
pub const BEACON_COOLDOWN_OPEN_US: u64 = 50_000;

/// Maximum buffered indirect TX PSDUs per sleepy child device (`16` in full mode, `4` in `tables-128`).
///
/// Oldest frames are evicted when this cap is reached so a dead or unpolling sleepy child
/// cannot cause unbounded heap growth.
#[cfg(all(feature = "tables-128", not(feature = "tables-256")))]
pub const MAX_INDIRECT_TX_PER_DEVICE: usize = 4;
/// Maximum buffered indirect TX PSDUs per sleepy child device (`16` in full mode, `4` in `tables-128`).
///
/// Oldest frames are evicted when this cap is reached so a dead or unpolling sleepy child
/// cannot cause unbounded heap growth.
#[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
pub const MAX_INDIRECT_TX_PER_DEVICE: usize = 16;

/// Maximum distinct destination IEEE addresses buffered simultaneously in `indirect_tx_queue` (`32` in full mode, `16` in `tables-128`).
#[cfg(all(feature = "tables-128", not(feature = "tables-256")))]
pub const MAX_INDIRECT_TX_DEVICES: usize = 16;
/// Maximum distinct destination IEEE addresses buffered simultaneously in `indirect_tx_queue` (`32` in full mode, `16` in `tables-128`).
#[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
pub const MAX_INDIRECT_TX_DEVICES: usize = 32;

/// Maximum distinct unverified pending-join IEEE addresses allowed simultaneously in
/// `indirect_tx_queue` (`8`), reserving at least `24` slots for already-paired children.
pub const MAX_PENDING_JOIN_INDIRECT_DEVICES: usize = 8;

/// Maximum concurrent direct-to-coordinator (`parent_short == 0x0000`) pending-join timeout
/// entries (`8`), preventing unauthenticated MAC Association / unsecured NWK Rejoin floods from
/// starving router-mediated `Update-Device` joins or triggering 64-frame `NWK Leave` bursts.
pub const MAX_DIRECT_MAC_PENDING_JOINS: usize = 8;

/// Maximum concurrent router-mediated pending-join timeout entries per parent router (`8`),
/// preventing a single router's `Update-Device(StandardUnsecuredJoin)` flood from saturating
/// the global `pending_join_timeouts` table.
pub const MAX_PENDING_JOINS_PER_PARENT: usize = 8;

/// Maximum distinct unknown/denied association IEEE entries allowed simultaneously in
/// `indirect_tx_queue` (`4`), preventing unauthenticated `AssociationRequest` floods from
/// exhausting heap or RCP `MacSrcMatch` slots.
pub const MAX_DENIED_ASSOC_INDIRECT_DEVICES: usize = 4;

/// Maximum `is_denied`-tagged indirect TX entries buffered simultaneously per device (`2`:
/// sufficient for one `Rejoin Response` + `Transport-Key` pair when `permit_join` is closed).
const MAX_DENIED_INDIRECT_TX_PER_DEVICE: usize = 2;

/// Maximum temporary SED NWK Rejoin poll aliases (`old_short -> device_ieee`) tracked
/// while an indirect `Rejoin Response` is awaiting a `Data Request` poll on the old short address.
const MAX_REJOIN_POLL_ALIASES: usize = 16;

/// Maximum temporary pending sleepy-rejoin hints (`device_ieee -> timestamp_us`) tracked
/// between an unsecured TC `Rejoin Request` with `rx_on_when_idle == false` and the
/// subsequent NWK-secured `End Device Timeout Request` (`0x0B`).
const MAX_PENDING_REJOIN_SLEEPY: usize = 16;

/// TTL for pending sleepy-rejoin hints (`30 s`).
const PENDING_REJOIN_SLEEPY_TTL_US: u64 = 30_000_000;

/// Maximum pending Trust Center rejoin frame-counter re-anchor entries (`device_ieee -> ts_us`).
const MAX_PENDING_TC_REJOIN_FC_RESET: usize = 32;

/// TTL for pending Trust Center rejoin frame-counter re-anchor window (`30 s`).
const PENDING_TC_REJOIN_FC_RESET_TTL_US: u64 = 30_000_000;

/// Cadence for checking direct end-device child aging in [`ZigbeeHost::tick_with`] (`1 s`).
const CHILD_AGING_TICK_INTERVAL_US: u64 = 1_000_000;

/// Maximum aged-out direct end-device IEEE entries retained so a subsequent MAC `Data Request`
/// poll triggers an NWK `Leave(request=1, rejoin=1)` per `05-3474-23` §3.6.10.4 (p. 402).
const MAX_AGED_OUT_CHILDREN: usize = 32;

/// Safety offset added to restored outgoing NWK/APS frame counters on [`ZigbeeHost::restore_snapshot`]
/// (Zigbee PRO §4.4.4) so frames transmitted between the last NV write and a crash can never
/// cause AES-CCM* nonce reuse or replay rejection by peers.
pub const SNAPSHOT_FC_SAFETY_JUMP: u32 = 1024;

/// Default Zigbee PRO §3.4.8 Link Status jitter bound (`±1 s` = `1_000_000` us).
pub const LINK_STATUS_JITTER_US: u64 = 1_000_000;

/// Maximum number of per-IEEE device records tracked in [`ZigbeeHost`].
#[cfg(all(feature = "tables-128", not(feature = "tables-256")))]
pub const MAX_DEVICES: usize = 128;
/// Maximum number of per-IEEE device records tracked in [`ZigbeeHost`].
#[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
pub const MAX_DEVICES: usize = 256;
const _: () = assert!(MAX_DEVICES <= 256);

/// Default maximum direct end-device children for [`ZigbeeHostConfig::new`].
///
/// - Standalone Zigbee-only (`radio-direct` without `multipan-shaper` / MultiPAN): `32`
///   (matching EmberZNet's 32 direct sleepy end-device children when there is no Thread contention).
/// - MultiPAN (`multipan-shaper` enabled or non-`radio-direct`): [`MAX_END_DEVICE_CHILDREN`] (`0`),
///   preserving `end_device_capacity = false` so sleepy children attach to mains-powered routers.
#[cfg(all(feature = "radio-direct", not(feature = "multipan-shaper")))]
pub const DEFAULT_MAX_END_DEVICE_CHILDREN: u8 = 32;
/// Default maximum direct end-device children for [`ZigbeeHostConfig::new`].
///
/// - Standalone Zigbee-only (`radio-direct` without `multipan-shaper` / MultiPAN): `32`
///   (matching EmberZNet's 32 direct sleepy end-device children when there is no Thread contention).
/// - MultiPAN (`multipan-shaper` enabled or non-`radio-direct`): [`MAX_END_DEVICE_CHILDREN`] (`0`),
///   preserving `end_device_capacity = false` so sleepy children attach to mains-powered routers.
#[cfg(not(all(feature = "radio-direct", not(feature = "multipan-shaper"))))]
pub const DEFAULT_MAX_END_DEVICE_CHILDREN: u8 = MAX_END_DEVICE_CHILDREN;

/// Maximum number of staged unverified Trust Center Link Keys held simultaneously.
#[cfg(all(feature = "tables-128", not(feature = "tables-256")))]
pub const MAX_PENDING_TCLK: usize = 16;
/// Maximum number of staged unverified Trust Center Link Keys held simultaneously.
#[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
pub const MAX_PENDING_TCLK: usize = 64;

/// Maximum number of locally registered coordinator application endpoints.
pub const MAX_LOCAL_ENDPOINTS: usize = 32;

/// Maximum queued frames in `ZigbeeHost::immediate_tx` before oldest frames are dropped
/// so NVS or Inter-PAN stalls cannot cause unbounded heap growth.
#[cfg(all(feature = "tables-128", not(feature = "tables-256")))]
pub const MAX_IMMEDIATE_TX: usize = 16;
/// Maximum queued frames in `ZigbeeHost::immediate_tx` before oldest frames are dropped
/// so NVS or Inter-PAN stalls cannot cause unbounded heap growth.
#[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
pub const MAX_IMMEDIATE_TX: usize = 64;

#[cfg(all(feature = "tables-128", not(feature = "tables-256")))]
const IMMEDIATE_TX_SHRINK_THRESHOLD: usize = 256;
#[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
const IMMEDIATE_TX_SHRINK_THRESHOLD: usize = 1024;

/// Per-IEEE cooldown for unsecured NWK `Rejoin Request` (`0x06`) frames while Permit-Join is open (`5 s`).
const UNSECURED_REJOIN_PER_IEEE_COOLDOWN_US: u64 = 5_000_000;
/// Per-IEEE cooldown for unsecured NWK `Rejoin Request` (`0x06`) frames while Permit-Join is closed (`15 s`).
const UNSECURED_REJOIN_CLOSED_PER_IEEE_COOLDOWN_US: u64 = 15_000_000;
/// Global rate-limit window for unsecured NWK `Rejoin Request` frames (`1 s`).
const UNSECURED_REJOIN_GLOBAL_WINDOW_US: u64 = 1_000_000;
/// Maximum unsecured NWK `Rejoin Request` frames accepted globally per second while Permit-Join is open (`4`).
const UNSECURED_REJOIN_GLOBAL_MAX_PER_SEC: u8 = 4;
/// Maximum unsecured NWK `Rejoin Request` frames accepted globally per second while Permit-Join is closed (`2`).
const UNSECURED_REJOIN_CLOSED_GLOBAL_MAX_PER_SEC: u8 = 2;
/// Maximum tracked IEEE entries in the unsecured rejoin cooldown table (`64`).
const UNSECURED_REJOIN_COOLDOWN_CAP: usize = 64;

/// Descriptor for a locally registered coordinator application endpoint used to answer
/// OTA ZDO `Active_EP_req`, `Simple_Desc_req`, and `Match_Desc_req`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalEndpointDesc {
    pub endpoint: u8,
    pub profile_id: u16,
    pub device_id: u16,
    pub device_version: u8,
    pub in_clusters: Vec<u16>,
    pub out_clusters: Vec<u16>,
}

/// APS metadata captured directly from the single-pass NWK/APS RX decryption in
/// [`ZigbeeHost::handle_mac_psdu_rx_with_meta`], avoiding duplicate NWK decryption in `zigbee-ncp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RxApsMeta {
    pub dst_endpoint: u8,
    pub group_id: u16,
    pub profile_id: u16,
    pub was_groupcast: bool,
    pub was_broadcast: bool,
    pub aps_counter: u8,
    pub radius: u8,
    pub security_use: bool,
    pub mac_src_addr: u16,
    pub raw_zcl: Vec<u8>,
}

/// Per-frame TX origin metadata emitted alongside each Spinel frame by
/// [`ZigbeeHost::tick_with_burst_cap_meta`], enabling exact Spinel TID correlation in
/// `zigbee-ncp` without fragile single-TID guesses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpinelTxMeta {
    /// APS-ACK-requested unicast (initial transmit or APS retry).
    InFlightUnicast { dst_addr: u16, aps_counter: u8 },
    /// Non-APS-ACK unicast emitted from `StormShaper::unicast_queue`.
    UnicastNoAck { dst_addr: u16, aps_counter: u8 },
    /// APS broadcast or groupcast emitted from `StormShaper::broadcast_queue`.
    Broadcast { aps_counter: Option<u8> },
    /// Control frame, MAC/NWK command, indirect poll reply, or coalesced groupcast.
    Other,
}

/// A raw IEEE 802.15.4 MAC PSDU ready for radio-direct transmission without Spinel framing.
#[cfg(feature = "radio-direct")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawMacTx {
    /// Raw IEEE 802.15.4 PSDU bytes (MAC header + payload + 2-byte FCS).
    pub psdu: Vec<u8>,
    /// IEEE 802.15.4 channel (`11..=26`) from coordinator configuration.
    pub channel: u8,
    /// Whether the MAC FCF Ack Request bit (bit 5 of FCF byte 0) is set.
    pub ack_req: bool,
    /// Per-frame TX origin metadata for APS confirm correlation.
    pub meta: SpinelTxMeta,
}

/// Errors returned by [`ZigbeeHost`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostError {
    #[cfg(feature = "radio-spinel")]
    WrongIid(Iid),
    #[cfg(feature = "radio-spinel")]
    Spinel(SpinelError),
    Frame(FrameError),
    Nwk(NwkError),
    ApsZcl(ApsZclError),
    /// An APS `Request-Key` (TCLK) arrived for `device_ieee`, but no caller-supplied
    /// unique CSPRNG Trust Center Link Key was staged via [`ZigbeeHost::register_pending_tclk`].
    MissingPendingTclk(u64),
}

impl core::fmt::Display for HostError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            #[cfg(feature = "radio-spinel")]
            Self::WrongIid(iid) => write!(f, "unexpected Spinel IID: {iid:?}"),
            #[cfg(feature = "radio-spinel")]
            Self::Spinel(e) => write!(f, "Spinel error: {e}"),
            Self::Frame(e) => write!(f, "IEEE 802.15.4 frame error: {e}"),
            Self::Nwk(e) => write!(f, "NWK error: {e}"),
            Self::ApsZcl(e) => write!(f, "APS/ZCL error: {e}"),
            Self::MissingPendingTclk(ieee) => {
                write!(
                    f,
                    "no pending CSPRNG TCLK provisioned for device 0x{ieee:016X}"
                )
            }
        }
    }
}

impl core::error::Error for HostError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            #[cfg(feature = "radio-spinel")]
            Self::Spinel(e) => Some(e),
            Self::Frame(e) => Some(e),
            Self::Nwk(e) => Some(e),
            Self::ApsZcl(e) => Some(e),
            #[cfg(feature = "radio-spinel")]
            Self::WrongIid(_) => None,
            Self::MissingPendingTclk(_) => None,
        }
    }
}

#[cfg(feature = "radio-spinel")]
impl From<SpinelError> for HostError {
    fn from(e: SpinelError) -> Self {
        Self::Spinel(e)
    }
}

impl From<FrameError> for HostError {
    fn from(e: FrameError) -> Self {
        Self::Frame(e)
    }
}

impl From<NwkError> for HostError {
    fn from(e: NwkError) -> Self {
        Self::Nwk(e)
    }
}

impl From<ApsZclError> for HostError {
    fn from(e: ApsZclError) -> Self {
        Self::ApsZcl(e)
    }
}

/// Configuration for [`ZigbeeHost`].
#[derive(Clone)]
pub struct ZigbeeHostConfig {
    pub pan_id: u16,
    pub extended_pan_id: u64,
    pub ext_addr: u64,
    pub network_key: [u8; 16],
    pub network_key_seq_num: u8,
    /// Initial outgoing NWK security frame counter (load from NV storage on restart; default `1`).
    pub initial_nwk_frame_counter: u32,
    /// Initial outgoing APS security frame counter (load from NV storage on restart; default `1`).
    pub initial_aps_frame_counter: u32,
    pub channel: u8,
    /// Maximum direct end-device children (default [`DEFAULT_MAX_END_DEVICE_CHILDREN`]).
    pub max_end_device_children: u8,
    /// Temporary direct end-device child capacity enabled automatically when
    /// `max_end_device_children == 0` AND the network has zero known routers (neither in
    /// `neighbors` nor in `devices`), so fresh routerless networks can pair initial SEDs
    /// before the first mains-powered router joins. Default `0` (disabled).
    pub auto_bootstrap_end_device_children: u8,
    pub nwk_update_id: u8,
    /// When `true`, unicasts to devices whose IEEE address is known omit the 8-byte
    /// `source_ieee` from the NWK Aux Security Header (`extended_nonce = false`), saving
    /// 8 bytes (256 us RF airtime) per frame. Default: `false`.
    // EDGE-CASE: Opt-in compact NWK aux header (extended_nonce = false) gated on
    // is_established_next_hop so newly joined or rebooted peers always receive the full
    // 8-byte extended_nonce first.
    pub compact_unicast_nonce: bool,
    /// Optional 32-byte CSPRNG seed enabling automatic per-device TCLK generation when an
    /// APS `Request-Key(TCLK = 0x04)` arrives without a pre-staged entry in `pending_tclk_keys`.
    /// Default: `None` (caller must stage keys via [`ZigbeeHost::register_pending_tclk`]).
    pub tclk_rng_seed: Option<[u8; 32]>,
    /// Optional periodic concentrator Many-to-One Route Request (`MTORR`) discovery interval in
    /// microseconds (`05-3474-23` §3.6.4.5.1 / `nwkConcentratorDiscoveryTime`, e.g.,
    /// `Some(DEFAULT_MTORR_PERIOD_US)` for 60 s). `None` (default) disables automatic periodic
    /// `MTORR` in [`ZigbeeHost::tick`]; `Some(0)` is also treated as disabled.
    pub mtorr_period_us: Option<u64>,
    /// Trust Center policy `allowRejoinsWithWellKnownKey` (`05-3474-23` §4.7.3 Table 4-42,
    /// pp. 511–512). Default is `false` per Zigbee 3.0 / `05-3474-23` §4.7.3 Table 4-42;
    /// when `true`, already-joined HA 1.2 / non-TCLK devices recorded in `self.devices` may
    /// complete Trust Center Rejoin while Permit-Join is closed.
    pub allow_rejoins_with_well_known_key: bool,
    /// `nwkMaxBroadcastRetries` (`05-3474-23` §3.6.6, pp. 392–395) for locally originated
    /// coordinator broadcasts awaiting passive-ACK from a neighbor router (`nwkPassiveAckTimeout`
    /// = 500 ms). Default `0` (disabled for single-shot unit tests); set to
    /// [`crate::nwk::NWK_MAX_BROADCAST_RETRIES`] (`3`) to enable full §3.6.6 passive-ACK retries.
    pub passive_ack_retries: u8,
    /// BDB `bdbTrustCenterRequireKeyExchange` (`13-0402` §10.2.5 / `SWRA198` §3.13.1.8 p. 210).
    /// Default `true`.
    pub tc_require_key_exchange: bool,
    /// Allow unauthenticated IEEE 802.15.4 MAC `Disassociation Notification` (`0x03`) frames to
    /// remove direct child/neighbor/route state. Default `false` so zero-key attackers cannot
    /// wipe coordinator state on a Zigbee PRO network (Zigbee PRO uses NWK-secured `Leave`).
    pub allow_unauthenticated_mac_disassoc: bool,
    /// Indirect TX persistence duration in microseconds for normal sleepy-child frames
    /// (default [`MAC_TRANSACTION_PERSISTENCE_TIME_US`] = `7_680_000` us). May be increased
    /// (e.g. `15_000_000`..`30_000_000` us) for slow-polling TRVs (Danfoss/Eurotronic) while
    /// preserving the `65 s` window for aged-out SED `Leave` frames.
    pub indirect_tx_persistence_us: u64,
    pub shaper: StormShaperConfig,
}

impl core::fmt::Debug for ZigbeeHostConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ZigbeeHostConfig")
            .field("pan_id", &self.pan_id)
            .field("extended_pan_id", &self.extended_pan_id)
            .field("ext_addr", &self.ext_addr)
            .field("network_key", &"[REDACTED]")
            .field("network_key_seq_num", &self.network_key_seq_num)
            .field("initial_nwk_frame_counter", &self.initial_nwk_frame_counter)
            .field("initial_aps_frame_counter", &self.initial_aps_frame_counter)
            .field("channel", &self.channel)
            .field("max_end_device_children", &self.max_end_device_children)
            .field(
                "auto_bootstrap_end_device_children",
                &self.auto_bootstrap_end_device_children,
            )
            .field("nwk_update_id", &self.nwk_update_id)
            .field("compact_unicast_nonce", &self.compact_unicast_nonce)
            .field(
                "tclk_rng_seed",
                &if self.tclk_rng_seed.is_some() {
                    "Some([REDACTED])"
                } else {
                    "None"
                },
            )
            .field("mtorr_period_us", &self.mtorr_period_us)
            .field(
                "allow_rejoins_with_well_known_key",
                &self.allow_rejoins_with_well_known_key,
            )
            .field("passive_ack_retries", &self.passive_ack_retries)
            .field("tc_require_key_exchange", &self.tc_require_key_exchange)
            .field(
                "allow_unauthenticated_mac_disassoc",
                &self.allow_unauthenticated_mac_disassoc,
            )
            .field(
                "indirect_tx_persistence_us",
                &self.indirect_tx_persistence_us,
            )
            .field("shaper", &self.shaper)
            .finish()
    }
}

impl Drop for ZigbeeHostConfig {
    fn drop(&mut self) {
        self.network_key.zeroize();
        if let Some(ref mut seed) = self.tclk_rng_seed {
            seed.zeroize();
        }
    }
}

impl ZigbeeHostConfig {
    /// Construct a coordinator config with `max_end_device_children = DEFAULT_MAX_END_DEVICE_CHILDREN`
    /// and default storm shaper.
    pub fn new(pan_id: u16, ext_addr: u64, network_key: [u8; 16], channel: u8) -> Self {
        Self {
            pan_id,
            extended_pan_id: ext_addr,
            ext_addr,
            network_key,
            network_key_seq_num: 0,
            initial_nwk_frame_counter: 1,
            initial_aps_frame_counter: 1,
            channel,
            max_end_device_children: DEFAULT_MAX_END_DEVICE_CHILDREN,
            auto_bootstrap_end_device_children: 0,
            nwk_update_id: 0,
            compact_unicast_nonce: false,
            tclk_rng_seed: None,
            mtorr_period_us: None,
            allow_rejoins_with_well_known_key: false,
            passive_ack_retries: 0,
            tc_require_key_exchange: true,
            allow_unauthenticated_mac_disassoc: false,
            indirect_tx_persistence_us: MAC_TRANSACTION_PERSISTENCE_TIME_US,
            shaper: StormShaperConfig::default(),
        }
    }
}

/// Events produced by [`ZigbeeHost::handle_spinel_rx`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostEvent {
    /// Non-`StreamRaw` Spinel frame ignored or acknowledged.
    #[cfg(feature = "radio-spinel")]
    SpinelControl {
        cmd: SpinelCmd,
        prop: Option<SpinelProp>,
    },
    /// Replied to an IEEE 802.15.4 Beacon Request with a coordinator Beacon frame.
    BeaconRequestReplied { beacon: ZigbeeBeaconPayload },
    /// Suppressed an IEEE 802.15.4 Beacon Request due to coordinator beacon rate-limit cooldown.
    BeaconRequestThrottled,
    /// Replied to an IEEE 802.15.4 MAC Association Request (`0x01`) with Association Response (`0x02`).
    AssociationResponded {
        device_ieee: u64,
        assigned_short: u16,
        status: u8,
    },
    /// Replied to an NWK `Rejoin Request` (`0x06`) with an NWK `Rejoin Response` (`0x07`).
    RejoinResponded {
        device_ieee: u64,
        assigned_short: u16,
        status: u8,
        secured: bool,
    },
    /// Received an IEEE 802.15.4 MAC `Data Request` (`0x04`) indirect poll from `device_ieee`.
    IndirectPoll { device_ieee: u64, frame_sent: bool },
    /// Replied to an IEEE 802.15.4 MAC `Orphan Notification` (`0x06`) with `Coordinator Realignment` (`0x08`).
    OrphanRealigned { device_ieee: u64, short_addr: u16 },
    /// Received an IEEE 802.15.4 MAC `Disassociation Notification` (`0x03`) and removed direct child state.
    Disassociated {
        device_ieee: u64,
        short_addr: Option<u16>,
        reason: u8,
    },
    /// Received an APS Acknowledgment matching (or unmatched against) an in-flight unicast.
    ApsAck {
        src_addr: u16,
        aps_counter: u8,
        matched_in_flight: bool,
    },
    /// Dropped a duplicate APS Data frame detected by the 8 s O(1) `(src16, aps_counter)` table.
    DuplicateApsFrame { src_addr: u16, aps_counter: u8 },
    /// Received a ZDO `Device_annce` (`0x0013`) and updated the neighbor table.
    DeviceAnnounced(DeviceAnnce),
    /// Auto-replied to an incoming ZDO request (`Node_Desc_req`, `Active_EP_req`, `Match_Desc_req`).
    ZdoRequestReplied {
        src_addr: u16,
        cluster_id: u16,
        tsn: u8,
    },
    /// Received an APS `Update-Device` (`0x06`) command from a parent router.
    UpdateDevice {
        parent_short: u16,
        cmd: UpdateDeviceCommand,
    },
    /// Received an NWK `Leave` (`0x04`) or APS `Update-Device` (`DeviceLeft`, `0x02`).
    DeviceLeft {
        short_addr: u16,
        ieee: u64,
        rejoin: bool,
    },
    /// Received an APS `Request-Key` (`0x08`) for a Trust Center Link Key and enqueued `Transport-Key`.
    TclkRequested { src_addr: u16, device_ieee: u64 },
    /// Received a valid APS `Verify-Key` (`0x0F`) and enqueued `Confirm-Key(SUCCESS)`.
    TclkVerified { device_ieee: u64 },
    /// Received an invalid APS `Verify-Key` (`0x0F`) and enqueued `Confirm-Key(SECURITY_FAIL)`.
    TclkVerifyFailed { device_ieee: u64 },
    /// Received ZCL `ReportAttributes` (`0x0A`) from a device.
    AttributeReports {
        src_addr: u16,
        src_ep: u8,
        cluster_id: u16,
        reports: Vec<AttributeReport>,
    },
    /// Received ZCL `ReadAttributesResponse` (`0x01`) from a device.
    ReadAttributesResponse {
        src_addr: u16,
        src_ep: u8,
        cluster_id: u16,
        records: Vec<ReadAttributeStatusRecord>,
    },
    /// Received an NWK command (e.g., `Route Record` `0x05`).
    NwkCommand { src_addr: u16, cmd_id: u8 },
    /// Received any other ZCL/APS data frame.
    ZclFrame {
        src_addr: u16,
        src_ep: u8,
        cluster_id: u16,
        payload: Vec<u8>,
    },
    /// Received a Zigbee Inter-PAN / Touchlink (`13-0402` §10) frame.
    InterPanFrame {
        src_pan_id: u16,
        src_ieee: Option<u64>,
        src_short: Option<u16>,
        cluster_id: u16,
        profile_id: u16,
        group_id: Option<u16>,
        was_broadcast: bool,
        payload: Vec<u8>,
    },
    /// Received a Zigbee Green Power (`14-0563`) stub-NWK GPDF frame.
    GreenPowerFrame {
        seq_num: u8,
        src_pan_id: u16,
        src_addr_mode: u8,
        src_addr: [u8; 8],
        dst_pan_id: u16,
        dst_addr_mode: u8,
        dst_addr: [u8; 8],
        gp_mpdu: Vec<u8>,
    },
    /// Received a single block of a fragmented APS Data frame (`05-3474-23` §2.2.8.4.5, pp. 104–105);
    /// reassembly is still in progress.
    ApsFragmentReceived {
        src_addr: u16,
        aps_counter: u8,
        block_number: u8,
        total_blocks: u8,
    },
    /// Received an NWK `Network Report` (`0x09`) reporting a PAN ID conflict (`05-3474-23` §3.4.9, pp. 309–311).
    PanIdConflictReported {
        src_addr: u16,
        epid: u64,
        conflicting_pan_ids: Vec<u16>,
    },
    /// MAC frame type ignored by the Zigbee coordinator (e.g., ACK or Beacon).
    IgnoredMacFrame(FrameType),
}

/// Sentinel short address in [`DeviceRecord`] when no valid 16-bit address is bound.
pub(in crate::host) const SHORT_ADDR_UNKNOWN: u16 = 0xFFFF;
/// [`DeviceRecord::flags`] bit indicating `incoming_nwk_fc` has been initialized.
const DEV_FLAG_HAS_NWK_FC: u8 = 1 << 0;
/// [`DeviceRecord::flags`] bit indicating `incoming_aps_fc` has been initialized.
const DEV_FLAG_HAS_APS_FC: u8 = 1 << 1;
/// [`DeviceRecord::flags`] bit indicating `0x0000` has transmitted at least one frame carrying its
/// EUI-64 (`extended_nonce = true` unicast, `AssociationResponse`, `RejoinResponse`, direct
/// `Transport-Key`) to this peer (or its `Link Status` reported `0x0000` with `outgoing_cost > 0`).
const DEV_FLAG_SENT_EXT_NONCE: u8 = 1 << 2;

/// Maximum concurrent APS fragmented RX+TX transactions (`#![no_std]` fixed capacity).
#[cfg(all(feature = "tables-128", not(feature = "tables-256")))]
pub(in crate::host) const APS_FRAG_MAX_SLOTS: usize = 2;
/// Maximum concurrent APS fragmented RX+TX transactions (`#![no_std]` fixed capacity).
#[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
pub(in crate::host) const APS_FRAG_MAX_SLOTS: usize = 6;
/// Maximum number of fragments per APS fragmented RX transaction.
pub(in crate::host) const APS_FRAG_MAX_BLOCKS: u8 = 8;
/// Maximum reassembled APS payload size in bytes (bounded by MT `AF_INCOMING_MSG` max ASDU).
pub(in crate::host) const APS_FRAG_MAX_PAYLOAD: usize = 230;
/// APS fragmentation reassembly TTL (8 s, matching `apscAckWaitDuration * (1 + apscMaxFrameRetries)`).
pub(in crate::host) const APS_FRAG_TTL_US: u64 = 8_000_000;

/// BDB `bdbTrustCenterNodeJoinTimeout` (`13-0402-13` §10.2.5 / Table 5: 15 seconds).
pub(in crate::host) const BDB_TC_NODE_JOIN_TIMEOUT_US: u64 = 15_000_000;
/// Bounded APS retry interval for unACKed TCLK commands (`Transport-Key(TCLK)` / `Confirm-Key`) (800 ms).
pub(in crate::host) const TCLK_CMD_RETRY_INTERVAL_US: u64 = 800_000;
/// Maximum APS retries for an unACKed TCLK command (`2` retries).
pub(in crate::host) const TCLK_CMD_MAX_RETRIES: u8 = 2;
/// Maximum concurrent pending TCLK command APS retry slots.
pub(in crate::host) const MAX_PENDING_TCLK_CMD_RETRIES: usize = 4;
/// Single bounded retry interval for multi-hop `APS Tunnel-Data(Transport-Key)` (700 ms).
pub(in crate::host) const TUNNEL_DATA_RETRY_INTERVAL_US: u64 = 700_000;
/// Maximum concurrent pending multi-hop `Tunnel-Data(Transport-Key)` retry slots.
pub(in crate::host) const MAX_PENDING_TUNNEL_RETRIES: usize = 4;
/// Initial delay (60 ms) after direct FFD `Association Response` before sending staged
/// `Transport-Key(NWK)` follow-up so the joining router finishes programming its MAC/NWK.
pub(in crate::host) const DIRECT_FOLLOWUP_DELAY_US: u64 = 60_000;
/// Bounded retry interval (500 ms) for direct FFD `Transport-Key(NWK)` follow-ups.
pub(in crate::host) const DIRECT_FOLLOWUP_RETRY_INTERVAL_US: u64 = 500_000;
/// Maximum bounded retries (2×) after the initial delayed direct FFD follow-up TX.
pub(in crate::host) const DIRECT_FOLLOWUP_MAX_RETRIES: u8 = 2;
/// Maximum concurrent pending direct FFD follow-up retry slots.
pub(in crate::host) const MAX_PENDING_DIRECT_FOLLOWUPS: usize = 8;
/// Retry interval (1.6 s, `apscAckWaitDuration`) for APS-encrypted unicast ACK tracking.
pub(in crate::host) const APS_ENC_ACK_RETRY_INTERVAL_US: u64 = 1_600_000;
/// Maximum bounded retries (2×, `apscMaxFrameRetries`) for APS-encrypted unicasts.
pub(in crate::host) const APS_ENC_ACK_MAX_RETRIES: u8 = 2;
/// Maximum concurrent pending APS-encrypted unicast ACK retry slots.
pub(in crate::host) const MAX_PENDING_APS_ENC_ACKS: usize = 8;
/// Post-TCLK-promotion grace window (6 s) during which sleepy/multi-hop `Verify-Key` retries
/// (e.g. 1.6 s / 3.2 s / 4.8 s) are not dropped as APS duplicates.
pub(in crate::host) const VERIFY_KEY_RETRY_GRACE_US: u64 = 6_000_000;
/// Maximum buffered `aps_tx_failures` records before oldest entries are dropped.
pub(in crate::host) const MAX_APS_TX_FAILURES: usize = 64;
/// Per-IEEE cooldown (30 s) for aged-out child poll `NWK Leave` enqueues.
pub(in crate::host) const AGED_OUT_LEAVE_COOLDOWN_US: u64 = 30_000_000;
/// Global rate limit (2/s) for aged-out child poll `NWK Leave` enqueues.
pub(in crate::host) const AGED_OUT_LEAVE_MAX_PER_SEC: u8 = 2;
/// Maximum buffered `NWK_BROADCAST_ALL` indirect TX entries per sleepy child.
pub(in crate::host) const MAX_INDIRECT_BROADCAST_PER_DEVICE: usize = 4;
/// Maximum buffered third-party forwarded unicast indirect TX entries per sleepy child.
pub(in crate::host) const MAX_INDIRECT_FORWARDED_PER_DEVICE: usize = 4;
/// Per-IEEE cooldown (500 ms) for failed APS `Verify-Key` `Confirm-Key` replies.
pub(in crate::host) const VERIFY_KEY_FAIL_PER_IEEE_COOLDOWN_US: u64 = 500_000;
/// Global per-second rate limit for failed APS `Verify-Key` `Confirm-Key` replies.
pub(in crate::host) const VERIFY_KEY_FAIL_MAX_PER_SEC: u8 = 4;
/// Maximum tracked IEEE entries for failed APS `Verify-Key` cooldown.
pub(in crate::host) const MAX_VERIFY_KEY_FAIL_TRACKED: usize = 32;
/// Global per-second rate limit for best-effort `NWK_STATUS` failure replies from forwarding.
pub(in crate::host) const NWK_STATUS_MAX_PER_SEC: u8 = 8;
/// Global per-second rate limit for non-sleepy secured NWK `Rejoin Response` replies (`II11-1`).
pub(in crate::host) const SECURED_REJOIN_REPLY_MAX_PER_SEC: u8 = 16;
/// Global per-second rate limit for unassociated APS `Request-Key` replies (`II11-3`).
pub(in crate::host) const UNASSOC_REQ_KEY_MAX_PER_SEC: u8 = 8;
/// Global per-second rate limit for `Update-Device(StandardUnsecuredJoin)` processing.
pub(in crate::host) const UPDATE_DEVICE_JOIN_MAX_PER_SEC: u8 = 16;
// VENDOR-QUIRK(xiaomi-aqara-ha12): Battery-swap low-FC streak detection & rate-limited
// Leave(rejoin=1) recovery constants for HA 1.2 SEDs that reset NWK FC to 0 on battery swap.
/// Maximum tracked direct end-device children with consecutive low-FC battery-swap streaks.
#[cfg(feature = "vendor-quirks")]
pub(in crate::host) const MAX_BATTERY_SWAP_FC_STREAK: usize = 16;
/// Window (60 s) for detecting strictly increasing post-battery-swap low NWK frame counters.
#[cfg(feature = "vendor-quirks")]
pub(in crate::host) const BATTERY_SWAP_FC_WINDOW_US: u64 = 60_000_000;
/// Maximum NWK frame counter eligible for post-battery-swap streak detection (`< 1024`).
#[cfg(feature = "vendor-quirks")]
pub(in crate::host) const BATTERY_SWAP_LOW_FC_MAX: u32 = 1024;
/// Minimum silence (60 s) since last accepted valid NWK frame before incrementing battery-swap streak.
#[cfg(feature = "vendor-quirks")]
pub(in crate::host) const BATTERY_SWAP_SILENCE_US: u64 = 60_000_000;
/// Dedicated per-IEEE cooldown (300 s) for battery-swap `Leave(rejoin=true)`.
#[cfg(feature = "vendor-quirks")]
pub(in crate::host) const BATTERY_SWAP_LEAVE_COOLDOWN_US: u64 = 300_000_000;
/// Strictly increasing low-FC count required to trigger a rate-limited `Leave(rejoin=1)`.
#[cfg(feature = "vendor-quirks")]
pub(in crate::host) const BATTERY_SWAP_FC_THRESHOLD: u8 = 3;
// VENDOR-QUIRK(innr-orvibo-moes): Suppress passive re-binding & app traffic from stubborn
// recently-left devices (rejoin=0) while Permit-Join is closed and re-send Leave(rejoin=0).
/// Maximum tracked recently-left IEEE addresses suppressed from passive re-binding.
#[cfg(feature = "vendor-quirks")]
pub(in crate::host) const MAX_RECENTLY_LEFT_IEEES: usize = 16;
/// TTL (120 s) for suppressing passive re-binding and app traffic from recently-left devices.
#[cfg(feature = "vendor-quirks")]
pub(in crate::host) const RECENTLY_LEFT_TTL_US: u64 = 120_000_000;
// VENDOR-QUIRK(osram-ledvance): Per-target 2 s failover cooldown for NWK Network Status
// route-failure storms from chatty routers.
/// Per-target failover cooldown (2 s) for NWK Network Status route-failure bursts.
#[cfg(feature = "vendor-quirks")]
pub(in crate::host) const ROUTE_STATUS_FAILOVER_COOLDOWN_US: u64 = 2_000_000;
/// Maximum tracked targets in `route_status_failover_last_us`.
#[cfg(feature = "vendor-quirks")]
pub(in crate::host) const MAX_ROUTE_STATUS_FAILOVER_TRACKED: usize = 32;

/// Per-packet RX authentication/source-consistency context passed explicitly
/// down the NWK → APS → ZDO / Security / Routing RX handler chain instead of
/// storing ambient mutable flags on [`ZigbeeHost`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RxContext {
    pub mac_src_ok: bool,
    pub auth_known_or_bound: bool,
}

/// Pending bounded APS retry for an unACKed TCLK command (`Transport-Key(TCLK)` or `Confirm-Key`).
///
/// Stores the APS frame bytes so each retry rebuilds the outer NWK+MAC Spinel frame
/// with a fresh `nwk_fc`, `nwk_seq`, `mac_dsn`, and current `source_routes` while
/// preserving identical APS counter & APS ciphertext (`05-3474-23` §2.2.8.4.2 / §4.3.1.2).
pub(in crate::host) struct PendingTclkCmdRetry {
    pub(in crate::host) src_short: u16,
    pub(in crate::host) aps_counter: u8,
    pub(in crate::host) aps_bytes: Vec<u8>,
    pub(in crate::host) next_retry_us: u64,
    pub(in crate::host) retries_left: u8,
    pub(in crate::host) relay_override: [u16; crate::nwk::MAX_SOURCE_ROUTE_HOPS],
    pub(in crate::host) relay_override_len: u8,
    pub(in crate::host) prioritized: bool,
}

/// Pending single bounded retry for a multi-hop `APS Tunnel-Data(Transport-Key)` command
/// (`S12-2`). Stores the outer APS `Tunnel-Data` command payload (already APS-encrypted) so
/// the 700 ms retry re-wraps it with a fresh NWK header and the latest `source_routes` for
/// `parent_short`.
pub(in crate::host) struct PendingTunnelRetry {
    pub(in crate::host) device_ieee: u64,
    pub(in crate::host) parent_short: u16,
    pub(in crate::host) outer_aps_bytes: Vec<u8>,
    pub(in crate::host) next_retry_us: u64,
    pub(in crate::host) retries_left: u8,
    pub(in crate::host) require_pending_join_timeout: bool,
}

impl Drop for PendingTunnelRetry {
    fn drop(&mut self) {
        self.outer_aps_bytes.zeroize();
    }
}

/// Pending delayed direct FFD follow-up frame (e.g. `Transport-Key(NWK)`) after
/// `Association Response`. Delayed ~60 ms and retried up to 2× until the device
/// emits its first authenticated NWK frame.
pub(in crate::host) struct PendingDirectFollowup {
    pub(in crate::host) device_ieee: u64,
    pub(in crate::host) psdu: Vec<u8>,
    pub(in crate::host) next_tx_us: u64,
    pub(in crate::host) retries_left: u8,
    pub(in crate::host) initial_sent: bool,
}

impl Drop for PendingDirectFollowup {
    fn drop(&mut self) {
        self.psdu.zeroize();
    }
}

/// Pending APS-ACK tracking & bounded retry for [`ZigbeeHost::send_aps_encrypted_unicast`].
/// Stores the already-encrypted APS frame bytes so retries rebuild the outer NWK+MAC frame with
/// fresh NWK FC/seq and current source routes while keeping identical APS counter & ciphertext.
pub(in crate::host) struct PendingApsEncAck {
    pub(in crate::host) dst_short: u16,
    pub(in crate::host) aps_counter: u8,
    pub(in crate::host) cluster_id: u16,
    pub(in crate::host) src_ep: u8,
    pub(in crate::host) dst_ep: u8,
    pub(in crate::host) skip_routing: bool,
    pub(in crate::host) radius: u8,
    pub(in crate::host) aps_bytes: Vec<u8>,
    pub(in crate::host) next_retry_us: u64,
    pub(in crate::host) retries_left: u8,
}

impl Drop for PendingApsEncAck {
    fn drop(&mut self) {
        self.aps_bytes.zeroize();
    }
}

/// Compact sorted-`Vec` map for small/cold integer-keyed tables (`#![no_std]`, deterministic
/// ascending key order, zero heap allocation when empty, eliminates per-type `BTreeMap` flash bloat).
#[derive(Clone, Debug)]
pub(crate) struct SmallSortedMap<K, V> {
    entries: Vec<(K, V)>,
}

impl<K, V> Default for SmallSortedMap<K, V> {
    #[inline]
    fn default() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}

pub(crate) enum SmallMapEntry<'a, K, V> {
    Occupied {
        entries: &'a mut Vec<(K, V)>,
        idx: usize,
    },
    Vacant {
        entries: &'a mut Vec<(K, V)>,
        idx: usize,
        key: K,
    },
}

impl<'a, K, V> SmallMapEntry<'a, K, V> {
    #[inline]
    pub(crate) fn or_default(self) -> &'a mut V
    where
        V: Default,
    {
        self.or_insert_with(V::default)
    }

    #[inline]
    pub(crate) fn or_insert_with(self, f: impl FnOnce() -> V) -> &'a mut V {
        match self {
            Self::Occupied { entries, idx } => &mut entries[idx].1,
            Self::Vacant { entries, idx, key } => {
                entries.insert(idx, (key, f()));
                &mut entries[idx].1
            }
        }
    }
}

impl<K: Ord, V> SmallSortedMap<K, V> {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    #[inline]
    pub(crate) fn contains_key(&self, key: &K) -> bool {
        self.entries.binary_search_by(|(k, _)| k.cmp(key)).is_ok()
    }

    #[inline]
    pub(crate) fn get_index(&self, idx: usize) -> Option<&(K, V)> {
        self.entries.get(idx)
    }

    #[inline]
    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        let idx = self.entries.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
        Some(&self.entries[idx].1)
    }

    #[inline]
    pub(crate) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let idx = self.entries.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
        Some(&mut self.entries[idx].1)
    }

    pub(crate) fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.entries.binary_search_by(|(k, _)| k.cmp(&key)) {
            Ok(idx) => Some(core::mem::replace(&mut self.entries[idx].1, value)),
            Err(idx) => {
                self.entries.insert(idx, (key, value));
                None
            }
        }
    }

    pub(crate) fn remove(&mut self, key: &K) -> Option<V> {
        let idx = self.entries.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
        Some(self.entries.remove(idx).1)
    }

    pub(crate) fn remove_if(&mut self, key: &K, pred: impl FnOnce(&V) -> bool) -> bool {
        let Ok(idx) = self.entries.binary_search_by(|(k, _)| k.cmp(key)) else {
            return false;
        };
        if pred(&self.entries[idx].1) {
            self.entries.remove(idx);
            true
        } else {
            false
        }
    }

    pub(crate) fn entry(&mut self, key: K) -> SmallMapEntry<'_, K, V> {
        match self.entries.binary_search_by(|(k, _)| k.cmp(&key)) {
            Ok(idx) => SmallMapEntry::Occupied {
                entries: &mut self.entries,
                idx,
            },
            Err(idx) => SmallMapEntry::Vacant {
                entries: &mut self.entries,
                idx,
                key,
            },
        }
    }

    #[inline]
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.entries.iter().map(|(k, v)| (k, v))
    }

    #[inline]
    pub(crate) fn keys(&self) -> impl Iterator<Item = &K> {
        self.entries.iter().map(|(k, _)| k)
    }

    #[inline]
    pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.iter().map(|(_, v)| v)
    }

    #[inline]
    pub(crate) fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.entries.iter_mut().map(|(_, v)| v)
    }

    pub(crate) fn retain(&mut self, mut f: impl FnMut(&K, &mut V) -> bool) {
        self.entries.retain_mut(|(k, v)| f(k, v));
    }
}

#[cfg(feature = "multipan-shaper")]
impl<V> SmallSortedMap<(u16, u8), V> {
    #[inline]
    pub(crate) fn range_for_addr(&self, addr: u16) -> &[((u16, u8), V)] {
        let start = self.entries.partition_point(|&((a, _), _)| a < addr);
        let rest = &self.entries[start..];
        let len = rest.partition_point(|&((a, _), _)| a == addr);
        &rest[..len]
    }
}

impl<'a, K, V> IntoIterator for &'a SmallSortedMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter =
        core::iter::Map<core::slice::Iter<'a, (K, V)>, fn(&'a (K, V)) -> (&'a K, &'a V)>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter().map(|(k, v)| (k, v))
    }
}

impl<'a, K, V> IntoIterator for &'a mut SmallSortedMap<K, V> {
    type Item = (&'a K, &'a mut V);
    type IntoIter =
        core::iter::Map<core::slice::IterMut<'a, (K, V)>, fn(&'a mut (K, V)) -> (&'a K, &'a mut V)>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter_mut().map(|(k, v)| (&*k, v))
    }
}

/// Compact sorted-`Vec` set for small integer tables (`sleepy_neighbors`, `child_keepalive_received`),
/// eliminating `BTreeSet<u16>` and `BTreeSet<u64>` monomorphizations and B-tree node allocations.
struct SmallSortedSet<T> {
    entries: Vec<T>,
}

impl<T: Ord> SmallSortedSet<T> {
    #[inline]
    const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    fn clear(&mut self) {
        self.entries.clear();
    }

    #[inline]
    fn contains(&self, value: &T) -> bool {
        self.entries.binary_search(value).is_ok()
    }

    fn insert(&mut self, value: T) -> bool {
        match self.entries.binary_search(&value) {
            Ok(_) => false,
            Err(idx) => {
                self.entries.insert(idx, value);
                true
            }
        }
    }

    fn remove(&mut self, value: &T) -> bool {
        match self.entries.binary_search(value) {
            Ok(idx) => {
                self.entries.remove(idx);
                true
            }
            Err(_) => false,
        }
    }
}

impl<'a, T> IntoIterator for &'a SmallSortedSet<T> {
    type Item = &'a T;
    type IntoIter = core::slice::Iter<'a, T>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

/// Flat byte-arena FIFO queue for immediate Spinel TX frames (capped at [`MAX_IMMEDIATE_TX`]).
///
/// Eliminates per-frame `Vec<u8>` heap allocations on hot RX paths such as APS ACK generation.
struct ImmediateTxQueue {
    data: Vec<u8>,
    lens: VecDeque<u16>,
    read_pos: usize,
}

impl ImmediateTxQueue {
    const fn new() -> Self {
        Self {
            data: Vec::new(),
            lens: VecDeque::new(),
            read_pos: 0,
        }
    }

    fn push_slice(&mut self, frame: &[u8]) {
        let Ok(frame_len) = u16::try_from(frame.len()) else {
            return;
        };
        if self.lens.len() >= MAX_IMMEDIATE_TX {
            if let Some(old_len) = self.lens.pop_front() {
                self.read_pos = self.read_pos.saturating_add(usize::from(old_len));
            }
            if self.lens.is_empty() {
                self.data.clear();
                self.read_pos = 0;
            }
        }
        if self.read_pos >= 512 && self.read_pos.saturating_mul(2) >= self.data.len() {
            self.data.drain(..self.read_pos);
            self.read_pos = 0;
        }
        self.data.extend_from_slice(frame);
        self.lens.push_back(frame_len);
    }

    fn len(&self) -> usize {
        self.lens.len()
    }

    fn clear(&mut self) {
        self.data.zeroize();
        self.data.clear();
        self.lens.clear();
        self.read_pos = 0;
    }

    fn drain_up_to(&mut self, max_frames: usize, mut emit: impl FnMut(&[u8])) -> usize {
        if self.lens.is_empty() || max_frames == 0 {
            return 0;
        }
        let mut drained = 0usize;
        while drained < max_frames {
            let Some(len) = self.lens.pop_front() else {
                break;
            };
            let start = self.read_pos;
            let end = start + usize::from(len);
            self.read_pos = end;
            emit(&self.data[start..end]);
            drained += 1;
        }
        if self.lens.is_empty() {
            self.data.clear();
            if self.data.capacity() > IMMEDIATE_TX_SHRINK_THRESHOLD * 2 {
                self.data.shrink_to(IMMEDIATE_TX_SHRINK_THRESHOLD);
            }
            self.read_pos = 0;
        } else if self.read_pos >= IMMEDIATE_TX_SHRINK_THRESHOLD {
            self.data.drain(..self.read_pos);
            self.read_pos = 0;
        }
        drained
    }
}

/// Active unsecured join awaiting BDB TCLK exchange (`Request-Key` -> `Verify-Key`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::host) struct PendingJoinTimeout {
    pub(in crate::host) parent_short: u16,
    pub(in crate::host) device_short: u16,
    pub(in crate::host) deadline_us: u64,
    pub(in crate::host) is_direct_end_device: bool,
    pub(in crate::host) rx_on_when_idle: bool,
}

/// Pending Trust Center rejoin / factory-reset FC-reset window entry for a device IEEE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::host) struct PendingTcRejoinEntry {
    pub(in crate::host) ts_us: u64,
    pub(in crate::host) allow_fc_reset: bool,
    pub(in crate::host) last_read_only_nwk_fc: Option<u32>,
    /// Verified-TCLK router `Update-Device(TrustCenterRejoin)` new `(device_short, parent_short)`
    /// allowed to rebind on the matching `Device_annce`.
    pub(in crate::host) tc_rejoin_new_short: Option<(u16, u16)>,
    /// `true` iff this entry was armed by a direct-to-coordinator join/rejoin path
    /// (`parent_short == COORDINATOR_SHORT_ADDR`), rather than a remote router `Update-Device`.
    pub(in crate::host) is_direct_rejoin: bool,
    /// `true` iff a direct sleepy (`!is_ffd && !rx_on_when_idle`) TC rejoin was accepted, so the
    /// first authenticated direct NWK frame from this device can promote `pending_rejoin_sleepy`
    /// even when Permit-Join was closed or a stale `source_routes` entry existed.
    pub(in crate::host) is_sleepy_direct_rejoin: bool,
    /// `true` iff armed by an authenticated router (`originator_has_unique_key`) sending
    /// `Update-Device(TrustCenterRejoin)` for a verified-TCLK child.
    pub(in crate::host) authenticated_router_tc_rejoin: bool,
}

/// Relayed NWK broadcast queued for pseudo-random `0..=64_000` us jitter (`05-3474-23` §3.6.6).
pub(in crate::host) struct DelayedBroadcastRelay {
    pub(in crate::host) nwk_hdr: crate::nwk::NwkHeader,
    pub(in crate::host) nwk_payload: Vec<u8>,
    pub(in crate::host) due_us: u64,
    pub(in crate::host) passive_ack: bool,
    pub(in crate::host) expected_relayers: Vec<u16>,
    pub(in crate::host) quorum_remaining: u8,
}

pub(in crate::host) struct ApsFragSlot {
    pub(in crate::host) in_use: bool,
    pub(in crate::host) src_addr: u16,
    pub(in crate::host) aps_counter: u8,
    pub(in crate::host) security: bool,
    pub(in crate::host) originator_ieee: u64,
    pub(in crate::host) dst_endpoint: Option<u8>,
    pub(in crate::host) src_endpoint: Option<u8>,
    pub(in crate::host) cluster_id: Option<u16>,
    pub(in crate::host) profile_id: Option<u16>,
    pub(in crate::host) total_blocks: u8,
    pub(in crate::host) next_expected_block: u8,
    pub(in crate::host) buf: [u8; APS_FRAG_MAX_PAYLOAD],
    pub(in crate::host) len: usize,
    pub(in crate::host) last_rx_us: u64,
}

impl ApsFragSlot {
    const fn empty() -> Self {
        Self {
            in_use: false,
            src_addr: 0,
            aps_counter: 0,
            security: false,
            originator_ieee: 0,
            dst_endpoint: None,
            src_endpoint: None,
            cluster_id: None,
            profile_id: None,
            total_blocks: 0,
            next_expected_block: 0,
            buf: [0u8; APS_FRAG_MAX_PAYLOAD],
            len: 0,
            last_rx_us: 0,
        }
    }

    pub(in crate::host) fn clear(&mut self) {
        let len = self.len.min(self.buf.len());
        self.buf[..len].zeroize();
        self.in_use = false;
        self.src_addr = 0;
        self.aps_counter = 0;
        self.security = false;
        self.originator_ieee = 0;
        self.dst_endpoint = None;
        self.src_endpoint = None;
        self.cluster_id = None;
        self.profile_id = None;
        self.total_blocks = 0;
        self.next_expected_block = 0;
        self.len = 0;
        self.last_rx_us = 0;
    }
}

impl Drop for ApsFragSlot {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

pub(in crate::host) struct PendingBroadcastPassiveAck {
    pub(in crate::host) nwk_hdr: crate::nwk::NwkHeader,
    pub(in crate::host) nwk_payload: Vec<u8>,
    pub(in crate::host) expected_relayers: Vec<u16>,
    pub(in crate::host) quorum_remaining: u8,
    pub(in crate::host) retries_left: u8,
    pub(in crate::host) next_retry_us: u64,
}

/// Consolidated per-IEEE device state (replaces 4 separate dense `BTreeMap`s).
struct DeviceRecord {
    incoming_nwk_fc: u32,
    incoming_aps_fc: u32,
    last_seen_seq: u32,
    short_addr: u16,
    flags: u8,
    link_key: Option<[u8; 16]>,
}

impl Default for DeviceRecord {
    fn default() -> Self {
        Self {
            incoming_nwk_fc: 0,
            incoming_aps_fc: 0,
            last_seen_seq: 0,
            short_addr: SHORT_ADDR_UNKNOWN,
            flags: 0,
            link_key: None,
        }
    }
}

impl Drop for DeviceRecord {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.link_key {
            k.zeroize();
        }
    }
}

impl DeviceRecord {
    #[inline]
    fn short_opt(&self) -> Option<u16> {
        (self.short_addr != SHORT_ADDR_UNKNOWN).then_some(self.short_addr)
    }

    #[inline]
    fn has_nwk_fc(&self) -> bool {
        (self.flags & DEV_FLAG_HAS_NWK_FC) != 0
    }

    #[inline]
    fn has_aps_fc(&self) -> bool {
        (self.flags & DEV_FLAG_HAS_APS_FC) != 0
    }

    #[inline]
    fn sent_ext_nonce(&self) -> bool {
        (self.flags & DEV_FLAG_SENT_EXT_NONCE) != 0
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.short_addr == SHORT_ADDR_UNKNOWN && self.flags == 0 && self.link_key.is_none()
    }
}

#[derive(Clone)]
struct InstallCodeEntry {
    seq: u32,
    key: Zeroizing<[u8; 16]>,
}

impl core::ops::Deref for InstallCodeEntry {
    type Target = [u8; 16];

    #[inline]
    fn deref(&self) -> &[u8; 16] {
        &self.key
    }
}

/// Pure-Rust Zigbee PRO Coordinator Host state machine speaking Multi-IID Spinel (`IID 1`).
pub struct ZigbeeHost {
    config: ZigbeeHostConfig,
    nwk_cipher: Aes128,
    #[allow(clippy::type_complexity)]
    prev_network_key: Option<Box<(u8, Zeroizing<[u8; 16]>, Aes128)>>,
    prev_nwk_incoming_fc: SmallSortedMap<u64, u32>,
    shaper: Box<HostShaper>,
    neighbors: NeighborTable,
    neighbor_link_costs: SmallSortedMap<u16, (u8, u8)>,
    source_routes: SourceRouteCache,
    route_discovery: Box<RouteDiscoveryTable>,
    incoming_btt: zigbee_pro_05_3474::ch3_nwk::broadcast::IncomingBtt,
    short_to_ieee: SmallSortedMap<u16, u64>,
    devices: SmallSortedMap<u64, DeviceRecord>,
    sorted_export_indices: Vec<u8>,
    sorted_link_key_entries: Vec<(u8, u8)>,
    sorted_direct_ed_entries: Vec<(u16, u16)>,
    export_order_dirty: bool,
    device_access_seq: u32,
    local_endpoints: Vec<LocalEndpointDesc>,
    unsecured_rejoin_last_us: SmallSortedMap<u64, u64>,
    unsecured_rejoin_window_start_us: u64,
    unsecured_rejoin_window_count: u8,
    router_tc_rejoin_last_us: SmallSortedMap<u64, u64>,
    router_tc_rejoin_window_start_us: u64,
    router_tc_rejoin_window_count: u8,
    denied_assoc_window_start_us: u64,
    denied_assoc_window_count: u8,
    denied_rejoin_window_start_us: u64,
    denied_rejoin_window_count: u8,
    open_assoc_window_start_us: u64,
    open_assoc_window_count: u8,
    addr_table_dirty: bool,
    rx_fc_dirty: bool,
    indirect_tx_queue: SmallSortedMap<u64, VecDeque<IndirectTxEntry>>,
    rejoin_poll_aliases: SmallSortedMap<u16, u64>,
    pending_rejoin_sleepy: SmallSortedMap<u64, u64>,
    pending_tc_rejoin_fc_reset: SmallSortedMap<u64, PendingTcRejoinEntry>,
    next_indirect_tx_expiry_us: u64,
    next_child_aging_due_us: u64,
    aps_dup_table: Box<ApsDupTable>,
    #[cfg(feature = "green-power")]
    gp_dup: Option<Box<crate::green_power::GpDuplicateTable>>,
    end_device_timeouts: SmallSortedMap<u16, u8>,
    sleepy_neighbors: SmallSortedSet<u16>,
    install_code_keys: SmallSortedMap<u64, InstallCodeEntry>,
    install_code_seq: u32,
    pending_tclk_keys: SmallSortedMap<u64, (u32, u64, Zeroizing<[u8; 16]>)>,
    pending_tclk_seq: u32,
    pending_join_timeouts: SmallSortedMap<u64, PendingJoinTimeout>,
    tclk_cipher_cache: Box<[Option<(u64, Aes128)>]>,
    tclk_cipher_cache_next: u8,
    tclk_rng_seed: Option<[u8; 32]>,
    tclk_rng_counter: u64,
    permit_join_until_us: Option<u64>,
    join_uses_install_code_key: bool,
    restored_children_need_rebase: bool,
    restored_routes_need_rebase: bool,
    end_device_children: Vec<u64>,
    child_keepalive_received: SmallSortedSet<u64>,
    current_end_device_children: u8,
    aged_out_children: Vec<u64>,
    aged_out_leave_last_us: SmallSortedMap<u64, u64>,
    aged_out_leave_window_start_us: u64,
    aged_out_leave_window_count: u8,
    next_router_short: u16,
    spinel_tid: u8,
    mac_seq: u8,
    nwk_seq: u8,
    nwk_frame_counter: u32,
    aps_frame_counter: u32,
    route_req_id: u8,
    periodic_link_status_enabled: bool,
    link_status_jitter_us: u64,
    last_link_status_tx_us: Option<u64>,
    next_link_status_due_us: Option<u64>,
    boot_time_us: Option<u64>,
    link_status_warmup_stage: u8,
    link_status_warmup_due_us: Option<u64>,
    link_status_warmup_router_count: u16,
    last_coord_bcast_us: Option<u64>,
    no_ack_streak: SmallSortedMap<u16, (u8, u64)>,
    // VENDOR-QUIRK(osram-ledvance): Per-target 2 s failover cooldown table for NWK Network Status.
    #[cfg(feature = "vendor-quirks")]
    route_status_failover_last_us: SmallSortedMap<u16, u64>,
    // VENDOR-QUIRK(xiaomi-aqara-ha12): Battery-swap low-FC streak & Leave(rejoin=1) cooldown state.
    #[cfg(feature = "vendor-quirks")]
    battery_swap_fc_streak: SmallSortedMap<u64, (u32, u8, u64)>,
    #[cfg(feature = "vendor-quirks")]
    battery_swap_leave_last_us: SmallSortedMap<u64, u64>,
    #[cfg(feature = "vendor-quirks")]
    ed_last_valid_nwk_rx_us: SmallSortedMap<u64, u64>,
    #[cfg(feature = "vendor-quirks")]
    host_start_or_restore_us: u64,
    // VENDOR-QUIRK(innr-orvibo-moes): Recently-left IEEE suppression map.
    #[cfg(feature = "vendor-quirks")]
    recently_left_ieees: SmallSortedMap<u64, u64>,
    passively_seeded_neighbors: SmallSortedSet<u16>,
    last_beacon_tx_us: Option<u64>,
    last_orphan_realign_tx_us: Option<u64>,
    orphan_realign_last_us: SmallSortedMap<u64, u64>,
    addr_conflict_last_us: SmallSortedMap<u64, u64>,
    zdo_reply_window_start_us: u64,
    zdo_reply_window_count: u8,
    route_reply_window_start_us: u64,
    route_reply_window_count: u8,
    route_reply_per_src: [(u16, u8); 16],
    nwk_status_tx_window_start_us: u64,
    nwk_status_tx_window_count: u8,
    secured_rejoin_reply_window_start_us: u64,
    secured_rejoin_reply_window_count: u8,
    unassoc_req_key_window_start_us: u64,
    unassoc_req_key_window_count: u8,
    update_device_join_window_start_us: u64,
    update_device_join_window_count: u8,
    update_device_join_last_us: SmallSortedMap<u64, u64>,
    req_key_last_us: SmallSortedMap<u64, u64>,
    verify_key_fail_window_start_us: u64,
    verify_key_fail_window_count: u8,
    verify_key_fail_last_us: SmallSortedMap<u64, u64>,
    last_failover_mtorr_us: Option<u64>,
    next_mtorr_due_us: Option<u64>,
    last_tick_us: u64,
    immediate_tx: ImmediateTxQueue,
    scheduled_scratch: Vec<HostScheduledTx>,
    rx_zcl_scratch: [u8; MAX_PSDU_LEN],
    rx_zcl_scratch_len: usize,
    use_rx_zcl_scratch: bool,
    aps_tx_failures: Vec<(u16, u8)>,
    aps_frag_slots: Option<Box<[ApsFragSlot]>>,
    pending_passive_acks: Vec<PendingBroadcastPassiveAck>,
    delayed_broadcast_relays: Vec<DelayedBroadcastRelay>,
    tclk_diag_ring: [TclkDiagEvent; TCLK_DIAG_RING_CAP],
    tclk_diag_head: u8,
    tclk_diag_count: u8,
    tclk_diag_total: u16,
    last_confirm_keys: Vec<(u16, Option<u8>, u64)>,
    pending_tclk_cmd_retries: Vec<PendingTclkCmdRetry>,
    pending_tunnel_retries: Vec<PendingTunnelRetry>,
    pending_direct_followups: Vec<PendingDirectFollowup>,
    pending_aps_enc_acks: Vec<PendingApsEncAck>,
    pending_link_status_chunks: Vec<Vec<u8>>,
    last_device_left_flags: (bool, bool),
    last_route_record_accepted: bool,
    expired_indirect_tx_confirms: Vec<(u16, u8)>,
}

impl Drop for ZigbeeHost {
    fn drop(&mut self) {
        if let Some(ref mut seed) = self.tclk_rng_seed {
            seed.zeroize();
        }
    }
}

impl ZigbeeHost {
    #[inline(never)]
    fn new_boxed_shaper(cfg: StormShaperConfig) -> Box<HostShaper> {
        Box::new(HostShaper::new(cfg))
    }

    #[inline(never)]
    fn new_boxed_route_discovery() -> Box<RouteDiscoveryTable> {
        Box::new(RouteDiscoveryTable::default())
    }

    #[inline(never)]
    fn new_boxed_aps_dup_table() -> Box<ApsDupTable> {
        Box::new(ApsDupTable::new(APS_DUP_TTL_US))
    }

    #[cfg(feature = "green-power")]
    #[inline(never)]
    pub(in crate::host) fn new_boxed_gp_dup() -> Box<crate::green_power::GpDuplicateTable> {
        Box::new(crate::green_power::GpDuplicateTable::new())
    }

    #[inline(never)]
    fn new_boxed_tclk_cipher_cache() -> Box<[Option<(u64, Aes128)>]> {
        let mut v = Vec::with_capacity(TCLK_CIPHER_CACHE_CAP);
        for _ in 0..TCLK_CIPHER_CACHE_CAP {
            v.push(None);
        }
        v.into_boxed_slice()
    }

    #[cold]
    #[inline(never)]
    pub(in crate::host) fn new_boxed_aps_frag_slots() -> Box<[ApsFragSlot]> {
        let mut v = Vec::with_capacity(APS_FRAG_MAX_SLOTS);
        for _ in 0..APS_FRAG_MAX_SLOTS {
            v.push(ApsFragSlot::empty());
        }
        v.into_boxed_slice()
    }

    /// Construct a heap-allocated [`ZigbeeHost`] with subtables initialized in separate
    /// non-inlined frames to minimize stack usage on embedded targets (e.g. ESP32-S3).
    #[inline(never)]
    pub fn new_boxed(config: ZigbeeHostConfig) -> Box<Self> {
        let nwk_cipher = Aes128::new(&config.network_key);
        let shaper = Self::new_boxed_shaper(config.shaper);
        let initial_fc = config.initial_nwk_frame_counter;
        let initial_aps_fc = config.initial_aps_frame_counter;
        let tclk_rng_seed = config.tclk_rng_seed;
        Box::new(Self {
            config,
            nwk_cipher,
            prev_network_key: None,
            prev_nwk_incoming_fc: SmallSortedMap::new(),
            shaper,
            neighbors: NeighborTable::new(),
            neighbor_link_costs: SmallSortedMap::new(),
            source_routes: SourceRouteCache::new(),
            route_discovery: Self::new_boxed_route_discovery(),
            incoming_btt: zigbee_pro_05_3474::ch3_nwk::broadcast::IncomingBtt::new(),
            short_to_ieee: SmallSortedMap::new(),
            devices: SmallSortedMap::new(),
            sorted_export_indices: Vec::new(),
            sorted_link_key_entries: Vec::new(),
            sorted_direct_ed_entries: Vec::new(),
            export_order_dirty: true,
            device_access_seq: 0,
            local_endpoints: Vec::new(),
            unsecured_rejoin_last_us: SmallSortedMap::new(),
            unsecured_rejoin_window_start_us: 0,
            unsecured_rejoin_window_count: 0,
            router_tc_rejoin_last_us: SmallSortedMap::new(),
            router_tc_rejoin_window_start_us: 0,
            router_tc_rejoin_window_count: 0,
            denied_assoc_window_start_us: 0,
            denied_assoc_window_count: 0,
            denied_rejoin_window_start_us: 0,
            denied_rejoin_window_count: 0,
            open_assoc_window_start_us: 0,
            open_assoc_window_count: 0,
            addr_table_dirty: false,
            rx_fc_dirty: false,
            indirect_tx_queue: SmallSortedMap::new(),
            rejoin_poll_aliases: SmallSortedMap::new(),
            pending_rejoin_sleepy: SmallSortedMap::new(),
            pending_tc_rejoin_fc_reset: SmallSortedMap::new(),
            next_indirect_tx_expiry_us: u64::MAX,
            next_child_aging_due_us: 0,
            aps_dup_table: Self::new_boxed_aps_dup_table(),
            #[cfg(feature = "green-power")]
            gp_dup: None,
            end_device_timeouts: SmallSortedMap::new(),
            sleepy_neighbors: SmallSortedSet::new(),
            install_code_keys: SmallSortedMap::new(),
            install_code_seq: 0,
            pending_tclk_keys: SmallSortedMap::new(),
            pending_tclk_seq: 0,
            pending_join_timeouts: SmallSortedMap::new(),
            tclk_cipher_cache: Self::new_boxed_tclk_cipher_cache(),
            tclk_cipher_cache_next: 0,
            tclk_rng_seed,
            tclk_rng_counter: 0,
            permit_join_until_us: None,
            join_uses_install_code_key: false,
            restored_children_need_rebase: false,
            restored_routes_need_rebase: false,
            end_device_children: Vec::new(),
            child_keepalive_received: SmallSortedSet::new(),
            current_end_device_children: 0,
            aged_out_children: Vec::new(),
            aged_out_leave_last_us: SmallSortedMap::new(),
            aged_out_leave_window_start_us: 0,
            aged_out_leave_window_count: 0,
            next_router_short: 0x1000,
            spinel_tid: 1,
            mac_seq: 1,
            nwk_seq: 1,
            nwk_frame_counter: initial_fc,
            aps_frame_counter: initial_aps_fc,
            route_req_id: 1,
            periodic_link_status_enabled: false,
            link_status_jitter_us: 0,
            last_link_status_tx_us: None,
            next_link_status_due_us: None,
            boot_time_us: None,
            link_status_warmup_stage: 0,
            link_status_warmup_due_us: None,
            link_status_warmup_router_count: 0,
            last_coord_bcast_us: None,
            no_ack_streak: SmallSortedMap::new(),
            #[cfg(feature = "vendor-quirks")]
            route_status_failover_last_us: SmallSortedMap::new(),
            #[cfg(feature = "vendor-quirks")]
            battery_swap_fc_streak: SmallSortedMap::new(),
            #[cfg(feature = "vendor-quirks")]
            battery_swap_leave_last_us: SmallSortedMap::new(),
            #[cfg(feature = "vendor-quirks")]
            ed_last_valid_nwk_rx_us: SmallSortedMap::new(),
            #[cfg(feature = "vendor-quirks")]
            host_start_or_restore_us: 0,
            #[cfg(feature = "vendor-quirks")]
            recently_left_ieees: SmallSortedMap::new(),
            passively_seeded_neighbors: SmallSortedSet::new(),
            last_beacon_tx_us: None,
            last_orphan_realign_tx_us: None,
            orphan_realign_last_us: SmallSortedMap::new(),
            addr_conflict_last_us: SmallSortedMap::new(),
            zdo_reply_window_start_us: 0,
            zdo_reply_window_count: 0,
            route_reply_window_start_us: 0,
            route_reply_window_count: 0,
            route_reply_per_src: [(0, 0); 16],
            nwk_status_tx_window_start_us: 0,
            nwk_status_tx_window_count: 0,
            secured_rejoin_reply_window_start_us: 0,
            secured_rejoin_reply_window_count: 0,
            unassoc_req_key_window_start_us: 0,
            unassoc_req_key_window_count: 0,
            update_device_join_window_start_us: 0,
            update_device_join_window_count: 0,
            update_device_join_last_us: SmallSortedMap::new(),
            req_key_last_us: SmallSortedMap::new(),
            verify_key_fail_window_start_us: 0,
            verify_key_fail_window_count: 0,
            verify_key_fail_last_us: SmallSortedMap::new(),
            last_failover_mtorr_us: None,
            next_mtorr_due_us: None,
            last_tick_us: 0,
            immediate_tx: ImmediateTxQueue::new(),
            scheduled_scratch: Vec::new(),
            rx_zcl_scratch: [0u8; MAX_PSDU_LEN],
            rx_zcl_scratch_len: 0,
            use_rx_zcl_scratch: false,
            aps_tx_failures: Vec::new(),
            aps_frag_slots: None,
            pending_passive_acks: Vec::new(),
            delayed_broadcast_relays: Vec::new(),
            tclk_diag_ring: [TclkDiagEvent::default(); TCLK_DIAG_RING_CAP],
            tclk_diag_head: 0,
            tclk_diag_count: 0,
            tclk_diag_total: 0,
            last_confirm_keys: Vec::new(),
            pending_tclk_cmd_retries: Vec::new(),
            pending_tunnel_retries: Vec::new(),
            pending_direct_followups: Vec::new(),
            pending_aps_enc_acks: Vec::new(),
            pending_link_status_chunks: Vec::new(),
            last_device_left_flags: (false, false),
            last_route_record_accepted: false,
            expired_indirect_tx_confirms: Vec::new(),
        })
    }

    pub fn new(config: ZigbeeHostConfig) -> Self {
        *Self::new_boxed(config)
    }

    #[inline]
    pub(in crate::host) fn is_known_joined_device(&self, ieee: u64) -> bool {
        self.devices
            .get(&ieee)
            .is_some_and(|r| r.short_opt().is_some() || r.link_key.is_some())
    }

    #[inline]
    pub(in crate::host) fn has_active_pending_tclk(&self, ieee: u64, now_us: u64) -> bool {
        self.pending_tclk_keys
            .get(&ieee)
            .is_some_and(|(_, exp, _)| *exp == 0 || now_us < *exp)
    }

    #[inline]
    pub(in crate::host) fn invalidate_export_order(&mut self) {
        self.export_order_dirty = true;
        self.sorted_export_indices.clear();
        self.sorted_link_key_entries.clear();
        self.sorted_direct_ed_entries.clear();
    }

    /// Register (or replace) a local coordinator application endpoint descriptor used to answer
    /// OTA ZDO `Active_EP_req`, `Simple_Desc_req`, and `Match_Desc_req`.
    ///
    /// Capped at [`MAX_LOCAL_ENDPOINTS`] (`32`); new endpoints beyond the cap are ignored.
    pub fn register_local_endpoint(&mut self, desc: LocalEndpointDesc) {
        if let Some(existing) = self
            .local_endpoints
            .iter_mut()
            .find(|ep| ep.endpoint == desc.endpoint)
        {
            *existing = desc;
            return;
        }
        if self.local_endpoints.len() >= MAX_LOCAL_ENDPOINTS {
            return;
        }
        let pos = self
            .local_endpoints
            .partition_point(|ep| ep.endpoint < desc.endpoint);
        self.local_endpoints.insert(pos, desc);
    }

    /// Unregister a locally registered coordinator application endpoint by endpoint ID.
    /// Returns `true` if an endpoint was removed.
    pub fn unregister_local_endpoint(&mut self, endpoint: u8) -> bool {
        if let Some(pos) = self
            .local_endpoints
            .iter()
            .position(|ep| ep.endpoint == endpoint)
        {
            self.local_endpoints.remove(pos);
            true
        } else {
            false
        }
    }

    /// Borrow all locally registered coordinator application endpoints (sorted by endpoint ID).
    pub fn local_endpoints(&self) -> &[LocalEndpointDesc] {
        &self.local_endpoints
    }

    /// Look up or insert a [`DeviceRecord`] for `ieee`, enforcing the [`MAX_DEVICES`] (`256`) cap.
    ///
    /// When full, evicts the oldest entry that has neither a short-address binding nor a custom
    /// TCLK. If all `MAX_DEVICES` entries have bindings or custom TCLKs, returns `None` without
    /// inserting so untrusted `aux.source_ieee` frames cannot grow the table unboundedly.
    fn ensure_device_entry_mut(&mut self, ieee: u64) -> Option<&mut DeviceRecord> {
        self.ensure_device_entry_mut_with_policy(ieee, false)
    }

    /// Look up or insert a [`DeviceRecord`] for `ieee`, optionally allowing Tier-2 LRU eviction
    /// of bound non-neighbor non-TCLK devices when `allow_bound_eviction` is `true` (e.g. while
    /// Permit-Join is open).
    fn ensure_device_entry_mut_with_policy(
        &mut self,
        ieee: u64,
        allow_bound_eviction: bool,
    ) -> Option<&mut DeviceRecord> {
        self.device_access_seq = self.device_access_seq.wrapping_add(1);
        let seq = self.device_access_seq;
        if self.devices.len() < MAX_DEVICES {
            return match self.devices.entry(ieee) {
                SmallMapEntry::Occupied { entries, idx } => {
                    let rec = &mut entries[idx].1;
                    rec.last_seen_seq = seq;
                    Some(rec)
                }
                SmallMapEntry::Vacant { entries, idx, key } => {
                    self.export_order_dirty = true;
                    self.sorted_export_indices.clear();
                    self.sorted_link_key_entries.clear();
                    self.sorted_direct_ed_entries.clear();
                    entries.insert(
                        idx,
                        (
                            key,
                            DeviceRecord {
                                last_seen_seq: seq,
                                ..DeviceRecord::default()
                            },
                        ),
                    );
                    Some(&mut entries[idx].1)
                }
            };
        }
        self.ensure_device_entry_mut_at_cap(ieee, seq, allow_bound_eviction)
    }

    #[cold]
    #[inline(never)]
    fn ensure_device_entry_mut_at_cap(
        &mut self,
        ieee: u64,
        seq: u32,
        allow_bound_eviction: bool,
    ) -> Option<&mut DeviceRecord> {
        if self.devices.contains_key(&ieee) {
            let rec = self.devices.get_mut(&ieee)?;
            rec.last_seen_seq = seq;
            return Some(rec);
        }
        let evict_ieee = self
            .devices
            .iter()
            .filter(|(_, rec)| rec.short_addr == SHORT_ADDR_UNKNOWN && rec.link_key.is_none())
            .max_by_key(|(_, rec)| seq.wrapping_sub(rec.last_seen_seq))
            .map(|(&k, _)| k)
            .or_else(|| {
                if !allow_bound_eviction {
                    return None;
                }
                self.devices
                    .iter()
                    .filter(|(&k, rec)| {
                        rec.link_key.is_none()
                            && !self.end_device_children.contains(&k)
                            && (rec.short_addr == SHORT_ADDR_UNKNOWN
                                || self.neighbors.get(rec.short_addr).is_none())
                    })
                    .max_by_key(|(_, rec)| seq.wrapping_sub(rec.last_seen_seq))
                    .map(|(&k, _)| k)
            });
        let evict_ieee = evict_ieee?;
        let evict_short = self
            .devices
            .get(&evict_ieee)
            .map_or(SHORT_ADDR_UNKNOWN, |rec| rec.short_addr);
        self.purge_device_state(evict_short, evict_ieee);
        self.invalidate_export_order();
        let rec = self.devices.entry(ieee).or_default();
        rec.last_seen_seq = seq;
        Some(rec)
    }

    fn ensure_trusted_device_entry_mut(&mut self, ieee: u64) -> &mut DeviceRecord {
        self.device_access_seq = self.device_access_seq.wrapping_add(1);
        self.invalidate_export_order();
        let rec = self.devices.entry(ieee).or_default();
        rec.last_seen_seq = self.device_access_seq;
        rec
    }

    /// Borrow the pre-expanded AES-128 NWK key cipher.
    pub fn nwk_cipher(&self) -> &Aes128 {
        &self.nwk_cipher
    }

    /// Update the active IEEE 802.15.4 channel (11..=26) in coordinator config.
    pub fn set_channel(&mut self, channel: u8) {
        if (11..=26).contains(&channel) {
            self.config.channel = channel;
        }
    }

    /// Update the active IEEE 802.15.4 16-bit PAN ID (`0x0001..=0xFFFE`) in coordinator config.
    pub fn set_pan_id(&mut self, pan_id: u16) {
        if pan_id != 0x0000 && pan_id != 0xFFFF {
            self.config.pan_id = pan_id;
        }
    }

    /// Open or close Zigbee Permit-Join (`0` closes, `1..=254` opens for `duration_secs` seconds;
    /// `255` is clamped to `254` per Zigbee 3.0 / BDB `13-0402` §8.3). Defaults to closed (`None`).
    pub fn permit_join(&mut self, duration_secs: u8, now_us: u64) {
        let clamped = duration_secs.min(254);
        let was_open = self.is_permit_join_open(now_us);
        self.permit_join_until_us = match clamped {
            0 => None,
            secs => Some(now_us.saturating_add(u64::from(secs) * 1_000_000)),
        };
        #[cfg(feature = "vendor-quirks")]
        if clamped > 0 {
            self.recently_left_ieees.clear();
        }
        if clamped > 0 && !was_open {
            self.unsecured_rejoin_last_us.clear();
            self.router_tc_rejoin_last_us.clear();
        }
    }

    // VENDOR-QUIRK(innr-orvibo-moes): Track recently-left devices (rejoin=0) to suppress
    // passive re-binding and app traffic while Permit-Join is closed and re-send Leave(rejoin=0).
    /// Record `ieee` as having recently left the network (`rejoin = false`) so that while
    /// Permit-Join is closed, passive re-binding and app traffic are suppressed and a
    /// rate-limited `NWK Leave(request=1, rejoin=0)` is re-sent.
    #[cfg(feature = "vendor-quirks")]
    pub fn mark_recently_left(&mut self, ieee: u64, now_us: u64) {
        if ieee == 0 || ieee == u64::MAX || ieee == self.config.ext_addr {
            return;
        }
        if !self.recently_left_ieees.contains_key(&ieee)
            && self.recently_left_ieees.len() >= MAX_RECENTLY_LEFT_IEEES
        {
            self.recently_left_ieees
                .retain(|_, &mut ts| now_us.saturating_sub(ts) < RECENTLY_LEFT_TTL_US);
            if self.recently_left_ieees.len() >= MAX_RECENTLY_LEFT_IEEES {
                if let Some(oldest) = self
                    .recently_left_ieees
                    .iter()
                    .min_by_key(|(_, &ts)| ts)
                    .map(|(&k, _)| k)
                {
                    self.recently_left_ieees.remove(&oldest);
                }
            }
        }
        self.recently_left_ieees.insert(ieee, now_us);
    }

    /// No-op stub when `vendor-quirks` is disabled.
    #[cfg(not(feature = "vendor-quirks"))]
    pub fn mark_recently_left(&mut self, _ieee: u64, _now_us: u64) {}

    #[cfg(feature = "vendor-quirks")]
    #[inline]
    pub(in crate::host) fn is_recently_left(&self, ieee: u64, now_us: u64) -> bool {
        self.recently_left_ieees
            .get(&ieee)
            .is_some_and(|&ts| now_us.saturating_sub(ts) < RECENTLY_LEFT_TTL_US)
    }

    #[cfg(not(feature = "vendor-quirks"))]
    #[allow(dead_code)]
    #[inline]
    pub(in crate::host) fn is_recently_left(&self, _ieee: u64, _now_us: u64) -> bool {
        false
    }

    /// Open or close Zigbee Permit-Join AND build an NWK-broadcast (`0xFFFC`) Spinel frame
    /// carrying ZDO `Mgmt_Permit_Joining_req` (`0x0036`) so all routers in the mesh open/close
    /// their joining windows in sync with the coordinator.
    ///
    /// Per Zigbee 3.0 / BDB `13-0402` §8.3, `duration_secs` is clamped to `254` (`0xFE`).
    pub fn permit_join_with_broadcast(
        &mut self,
        duration_secs: u8,
        now_us: u64,
    ) -> Result<Vec<u8>, HostError> {
        let clamped = duration_secs.min(254);
        self.permit_join(clamped, now_us);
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
        self.build_encrypted_nwk_data_spinel(NWK_BROADCAST_ROUTERS, false, &zdo_aps)
    }

    /// Return `true` if Permit-Join is currently open at `now_us`.
    pub fn is_permit_join_open(&self, now_us: u64) -> bool {
        match self.permit_join_until_us {
            None => false,
            Some(u64::MAX) => true,
            Some(until) => now_us < until,
        }
    }

    fn upsert_neighbor(&mut self, entry: NeighborEntry) {
        if let Some(evicted) = self.neighbors.upsert(entry) {
            self.neighbor_link_costs.remove(&evicted);
            self.passively_seeded_neighbors.remove(&evicted);
            if self
                .source_routes
                .get(evicted)
                .is_some_and(|e| e.relays.is_empty())
            {
                self.source_routes.remove(evicted);
            }
        }
    }

    pub fn config(&self) -> &ZigbeeHostConfig {
        &self.config
    }

    /// Effective maximum direct end-device children taking `auto_bootstrap_end_device_children`
    /// into account.
    ///
    /// When `max_end_device_children == 0` and `auto_bootstrap_end_device_children > 0`, permits
    /// direct end-device children only while the network has zero router neighbors AND zero known
    /// non-child devices in `self.devices` (guarding against post-reboot false bootstrap before
    /// restored routers check in).
    pub(crate) fn effective_max_end_device_children(&self) -> u8 {
        if self.config.max_end_device_children > 0 {
            return self.config.max_end_device_children;
        }
        if self.config.auto_bootstrap_end_device_children > 0
            && !self
                .neighbors
                .iter()
                .any(|n| n.device_type == crate::nwk::DeviceType::Router)
            && self
                .devices
                .keys()
                .all(|ieee| self.end_device_children.contains(ieee))
        {
            return self.config.auto_bootstrap_end_device_children;
        }
        0
    }

    /// Opt in or out of processing unauthenticated IEEE 802.15.4 MAC Disassociation Notification
    /// frames (`0x03`). Defaults to `false` to prevent off-path unauthenticated disassociation DoS.
    pub fn set_allow_unauthenticated_mac_disassoc(&mut self, allow: bool) {
        self.config.allow_unauthenticated_mac_disassoc = allow;
    }

    /// Increment and return the coordinator's `nwkUpdateId` (`05-3474-23` §3.6.9 /
    /// ZDO `Mgmt_NWK_Update_req`).
    pub fn bump_nwk_update_id(&mut self) -> u8 {
        self.config.nwk_update_id = self.config.nwk_update_id.wrapping_add(1);
        self.config.nwk_update_id
    }

    /// Explicitly set the coordinator's `nwkUpdateId` (e.g. from `Mgmt_NWK_Update_req` `0xFE`/`0xFF`).
    pub fn set_nwk_update_id(&mut self, id: u8) {
        self.config.nwk_update_id = id;
    }

    /// Push a frame onto `immediate_tx`, evicting the oldest entry if already at
    /// [`MAX_IMMEDIATE_TX`] (`64`) so NVS/Inter-PAN stalls cannot OOM.
    pub(crate) fn push_immediate_tx(&mut self, frame: Vec<u8>) {
        self.immediate_tx.push_slice(&frame);
    }

    /// Push a borrowed frame slice onto `immediate_tx` without per-frame heap allocation.
    pub(in crate::host) fn push_immediate_tx_slice(&mut self, frame: &[u8]) {
        self.immediate_tx.push_slice(frame);
    }

    /// Clear any active APS fragmentation reassembly slots belonging to `short_addr` or `ieee`.
    pub(in crate::host) fn clear_aps_frag_slots_for(&mut self, short_addr: u16, ieee: Option<u64>) {
        let Some(slots) = self.aps_frag_slots.as_deref_mut() else {
            return;
        };
        for slot in slots.iter_mut() {
            if slot.in_use
                && (slot.src_addr == short_addr || ieee.is_some_and(|e| slot.originator_ieee == e))
            {
                slot.clear();
            }
        }
    }

    /// Schedule a single bounded 700 ms retry for a multi-hop `APS Tunnel-Data(Transport-Key)`
    /// addressed to `parent_short` for `device_ieee` (`S12-2`), replacing any existing entry for
    /// `device_ieee` and evicting the oldest entry if already at [`MAX_PENDING_TUNNEL_RETRIES`].
    pub(in crate::host) fn enqueue_pending_tunnel_retry(
        &mut self,
        device_ieee: u64,
        parent_short: u16,
        outer_aps_bytes: Vec<u8>,
        require_pending_join_timeout: bool,
        now_us: u64,
    ) {
        self.pending_tunnel_retries
            .retain(|r| r.device_ieee != device_ieee);
        if self.pending_tunnel_retries.len() >= MAX_PENDING_TUNNEL_RETRIES {
            self.pending_tunnel_retries.remove(0);
        }
        self.pending_tunnel_retries.push(PendingTunnelRetry {
            device_ieee,
            parent_short,
            outer_aps_bytes,
            next_retry_us: now_us.saturating_add(TUNNEL_DATA_RETRY_INTERVAL_US),
            retries_left: 1,
            require_pending_join_timeout,
        });
    }

    /// Clear any pending multi-hop `Tunnel-Data(Transport-Key)` retry for `device_ieee`.
    #[inline]
    pub(in crate::host) fn clear_pending_tunnel_retry(&mut self, device_ieee: u64) {
        if !self.pending_tunnel_retries.is_empty() {
            self.pending_tunnel_retries
                .retain(|r| r.device_ieee != device_ieee);
        }
    }

    /// Schedule a delayed (~60 ms) direct FFD follow-up frame (`Transport-Key(NWK)`) with bounded
    /// 2× retry.
    pub(in crate::host) fn enqueue_pending_direct_followup(
        &mut self,
        device_ieee: u64,
        psdu: Vec<u8>,
        now_us: u64,
    ) {
        if self.pending_direct_followups.len() >= MAX_PENDING_DIRECT_FOLLOWUPS {
            self.pending_direct_followups.remove(0);
        }
        self.pending_direct_followups.push(PendingDirectFollowup {
            device_ieee,
            psdu,
            next_tx_us: now_us.saturating_add(DIRECT_FOLLOWUP_DELAY_US),
            retries_left: DIRECT_FOLLOWUP_MAX_RETRIES,
            initial_sent: false,
        });
    }

    /// Clear any pending direct FFD follow-up retries for `device_ieee` (e.g. on first NWK frame).
    #[inline]
    pub(in crate::host) fn clear_pending_direct_followup(&mut self, device_ieee: u64) {
        if !self.pending_direct_followups.is_empty() {
            self.pending_direct_followups
                .retain(|r| r.device_ieee != device_ieee);
        }
    }

    /// Track an APS-ACK-requested APS-encrypted unicast for bounded retries.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn record_pending_aps_enc_ack(
        &mut self,
        dst_short: u16,
        aps_counter: u8,
        cluster_id: u16,
        src_ep: u8,
        dst_ep: u8,
        skip_routing: bool,
        radius: u8,
        aps_bytes: Vec<u8>,
        now_us: u64,
    ) {
        self.pending_aps_enc_acks
            .retain(|r| !(r.dst_short == dst_short && r.aps_counter == aps_counter));
        if self.pending_aps_enc_acks.len() >= MAX_PENDING_APS_ENC_ACKS {
            let evicted = self.pending_aps_enc_acks.remove(0);
            self.record_aps_tx_failure(evicted.dst_short, evicted.aps_counter);
            if let Some(&dst_ieee) = self.short_to_ieee.get(&evicted.dst_short) {
                self.retain_indirect_tx_for_ieee(dst_ieee, true, |entry| {
                    entry.aps_counter != Some(evicted.aps_counter)
                });
            }
        }
        self.pending_aps_enc_acks.push(PendingApsEncAck {
            dst_short,
            aps_counter,
            cluster_id,
            src_ep,
            dst_ep,
            skip_routing,
            radius,
            aps_bytes,
            next_retry_us: now_us.saturating_add(APS_ENC_ACK_RETRY_INTERVAL_US),
            retries_left: APS_ENC_ACK_MAX_RETRIES,
        });
    }

    /// Match an incoming APS ACK against pending APS-encrypted unicasts.
    ///
    /// Returns `true` and clears the matching pending retry entry (and any buffered indirect copy)
    /// when found.
    pub fn on_aps_enc_ack(&mut self, src_addr: u16, aps_counter: u8) -> bool {
        let before = self.pending_aps_enc_acks.len();
        self.pending_aps_enc_acks
            .retain(|r| !(r.dst_short == src_addr && r.aps_counter == aps_counter));
        let matched = self.pending_aps_enc_acks.len() != before;
        if matched {
            if let Some(&dst_ieee) = self.short_to_ieee.get(&src_addr) {
                self.retain_indirect_tx_for_ieee(dst_ieee, true, |entry| {
                    entry.aps_counter != Some(aps_counter)
                });
            }
        }
        matched
    }

    /// Strict match of an incoming APS Data ACK against pending APS-encrypted unicasts,
    /// validating `(src_addr, aps_counter, cluster_id, src_ep, dst_ep)` so unrelated ACKs
    /// cannot falsely complete a pending APS-encrypted unicast or short-circuit `StormShaper`.
    pub fn on_aps_enc_ack_matched(
        &mut self,
        src_addr: u16,
        aps_counter: u8,
        cluster_id: u16,
        src_ep: u8,
        dst_ep: u8,
    ) -> bool {
        let before = self.pending_aps_enc_acks.len();
        self.pending_aps_enc_acks.retain(|r| {
            !(r.dst_short == src_addr
                && r.aps_counter == aps_counter
                && r.cluster_id == cluster_id
                && r.dst_ep == src_ep
                && r.src_ep == dst_ep)
        });
        let matched = self.pending_aps_enc_acks.len() != before;
        if matched {
            if let Some(&dst_ieee) = self.short_to_ieee.get(&src_addr) {
                self.retain_indirect_tx_for_ieee(dst_ieee, true, |entry| {
                    entry.aps_counter != Some(aps_counter)
                });
            }
        }
        matched
    }

    /// Return whether a pending APS-encrypted unicast ACK entry is currently active for
    /// `(dst_short, aps_counter)`.
    #[inline]
    pub(in crate::host) fn has_pending_aps_enc_ack(&self, dst_short: u16, aps_counter: u8) -> bool {
        self.pending_aps_enc_acks
            .iter()
            .any(|r| r.dst_short == dst_short && r.aps_counter == aps_counter)
    }

    /// Cancel a pending APS-encrypted unicast ACK entry without recording a failure.
    #[inline]
    pub(in crate::host) fn cancel_pending_aps_enc_ack(&mut self, dst_short: u16, aps_counter: u8) {
        if !self.pending_aps_enc_acks.is_empty() {
            self.pending_aps_enc_acks
                .retain(|r| !(r.dst_short == dst_short && r.aps_counter == aps_counter));
        }
    }

    /// Return the number of currently tracked pending APS-encrypted unicast ACKs.
    pub fn pending_aps_enc_ack_count(&self) -> usize {
        self.pending_aps_enc_acks.len()
    }

    /// Return the next outgoing NWK security frame counter for NV persistence across restarts.
    pub fn nwk_frame_counter(&self) -> u32 {
        self.nwk_frame_counter
    }

    /// Return the next outgoing APS security frame counter for NV persistence across restarts.
    pub fn aps_frame_counter(&self) -> u32 {
        self.aps_frame_counter
    }

    /// Advance the outgoing NWK security frame counter to at least `min_fc` without ever
    /// regressing it (e.g., when reconciling persisted frame counters after a transient NV error).
    pub fn raise_nwk_frame_counter(&mut self, min_fc: u32) {
        self.nwk_frame_counter = self.nwk_frame_counter.max(min_fc);
    }

    /// Advance the outgoing APS security frame counter to at least `min_fc` without ever
    /// regressing it (e.g., when restoring persisted TCLK frame counters after `ZigbeeHost::new`).
    pub fn raise_aps_frame_counter(&mut self, min_fc: u32) {
        self.aps_frame_counter = self.aps_frame_counter.max(min_fc);
    }

    /// Allocate and advance the outgoing NWK security frame counter so callers (e.g. `zigbee-ncp`)
    /// share the coordinator's single monotonic counter without conflicting sequences.
    pub fn next_nwk_frame_counter(&mut self) -> Result<u32, HostError> {
        Ok(self.alloc_nwk_frame_counter()?)
    }

    /// Allocate and advance the outgoing APS security frame counter so callers (e.g. `zigbee-ncp`)
    /// share the coordinator's single monotonic counter without conflicting sequences.
    pub fn next_aps_frame_counter(&mut self) -> Result<u32, HostError> {
        Ok(self.alloc_aps_frame_counter()?)
    }

    pub fn shaper_stats(&self) -> StormShaperStats {
        self.shaper.stats()
    }

    /// Purge queued/in-flight unicasts and cached state for `short_addr` while preserving
    /// registered group membership (e.g., on `Mgmt_Leave_req(rejoin=true)`).
    pub fn purge_device_queues_keep_groups(&mut self, short_addr: u16) {
        self.shaper.purge_device_queues_keep_groups(short_addr);
    }

    pub fn neighbors(&self) -> &NeighborTable {
        &self.neighbors
    }

    #[cfg(all(test, feature = "radio-spinel"))]
    pub(crate) fn neighbors_mut(&mut self) -> &mut NeighborTable {
        &mut self.neighbors
    }

    /// Return the latest `(incoming_cost, outgoing_cost)` reported for `short_addr`
    /// via incoming NWK `Link Status` (`0x08`) frames.
    pub fn neighbor_link_cost(&self, short_addr: u16) -> Option<(u8, u8)> {
        self.neighbor_link_costs.get(&short_addr).copied()
    }

    /// Look up the known IEEE extended address for a device's 16-bit short address.
    pub fn short_to_ieee(&self, short_addr: u16) -> Option<u64> {
        self.short_to_ieee.get(&short_addr).copied()
    }

    /// Look up the known 16-bit short address for a device's IEEE extended address.
    pub fn ieee_to_short(&self, ieee: u64) -> Option<u16> {
        self.devices.get(&ieee).and_then(DeviceRecord::short_opt)
    }

    /// Return and clear whether the short<->IEEE address table changed since the last call.
    pub fn take_addr_table_dirty(&mut self) -> bool {
        core::mem::replace(&mut self.addr_table_dirty, false)
    }

    /// Return and clear whether per-device incoming NWK/APS frame counters crossed a persistence
    /// boundary since the last call (every 64 incoming NWK frames or on any incoming APS FC advance).
    pub fn take_rx_fc_dirty(&mut self) -> bool {
        core::mem::replace(&mut self.rx_fc_dirty, false)
    }

    /// Allocate the next monotonic 8-bit APS counter from the single unified coordinator APS counter
    /// (shared across unicast, broadcast, groupcast, and command frames per Zigbee PRO §2.2.8.4.2).
    /// Advance the host's internal clock to at least `now_us` and rebase any
    /// snapshot-restored direct end-device children onto `now_us`.
    pub fn sync_clock(&mut self, now_us: u64) {
        if self.boot_time_us.is_none() {
            self.boot_time_us = Some(now_us);
        }
        self.last_tick_us = self.last_tick_us.max(now_us);
        self.rebase_restored_children(now_us);
        self.rebase_restored_routes(now_us);
        self.expire_aps_frag_slots(now_us);
    }

    fn expire_aps_frag_slots(&mut self, now_us: u64) {
        if self.aps_frag_slots.is_some() {
            let frag_ttl_us = self.config.indirect_tx_persistence_us.max(APS_FRAG_TTL_US);
            if let Some(slots) = self.aps_frag_slots.as_deref_mut() {
                for slot in slots.iter_mut() {
                    if slot.in_use
                        && slot.originator_ieee != zigbee_pro_05_3474::ch2_aps::APS_FRAG_TX_MARKER
                        && now_us.saturating_sub(slot.last_rx_us) >= frag_ttl_us
                    {
                        slot.clear();
                    }
                }
            }
            self.prune_stale_tx_frag_slots();
        }
    }

    pub fn alloc_aps_counter(&mut self) -> u8 {
        self.shaper.alloc_aps_counter()
    }

    /// Return `true` iff `mac_dst` has a known IEEE binding, we have received at least one
    /// NWK-secured frame from it (`DEV_FLAG_HAS_NWK_FC`), AND `0x0000` has already proven that
    /// `mac_dst` knows the coordinator's EUI-64 (`DEV_FLAG_SENT_EXT_NONCE`), so compact NWK
    /// nonces (`extended_nonce = false`) are safe to emit.
    pub fn is_established_next_hop(&self, mac_dst: u16) -> bool {
        self.short_to_ieee
            .get(&mac_dst)
            .and_then(|ieee| self.devices.get(ieee))
            .is_some_and(|rec| rec.has_nwk_fc() && rec.sent_ext_nonce())
    }

    #[inline]
    fn mark_sent_ext_nonce_short(&mut self, short_addr: u16) {
        if let Some(&ieee) = self.short_to_ieee.get(&short_addr) {
            if let Some(rec) = self.devices.get_mut(&ieee) {
                rec.flags |= DEV_FLAG_SENT_EXT_NONCE;
            }
        }
    }

    #[inline]
    fn mark_sent_ext_nonce_ieee(&mut self, device_ieee: u64) {
        if let Some(rec) = self.devices.get_mut(&device_ieee) {
            rec.flags |= DEV_FLAG_SENT_EXT_NONCE;
        }
    }

    fn bind_short_to_ieee(&mut self, short_addr: u16, device_ieee: u64) -> bool {
        self.bind_short_to_ieee_inner(short_addr, device_ieee, false, false)
    }

    fn bind_short_to_ieee_with_eviction(
        &mut self,
        short_addr: u16,
        device_ieee: u64,
        allow_bound_eviction: bool,
    ) -> bool {
        self.bind_short_to_ieee_inner(short_addr, device_ieee, false, allow_bound_eviction)
    }

    fn bind_short_to_ieee_inner(
        &mut self,
        short_addr: u16,
        device_ieee: u64,
        trusted: bool,
        allow_bound_eviction: bool,
    ) -> bool {
        if self.short_to_ieee.get(&short_addr) == Some(&device_ieee) {
            return true;
        }
        let rec = if trusted {
            self.ensure_trusted_device_entry_mut(device_ieee)
        } else {
            let Some(rec) =
                self.ensure_device_entry_mut_with_policy(device_ieee, allow_bound_eviction)
            else {
                return false;
            };
            rec
        };
        let evicted_short = rec.short_opt().filter(|&s| s != short_addr);
        rec.short_addr = short_addr;
        self.addr_table_dirty = true;
        self.invalidate_export_order();
        if let Some(old_short) = evicted_short {
            self.short_to_ieee.remove(&old_short);
        }
        if self.rejoin_poll_aliases.remove(&short_addr).is_some()
            && (evicted_short.is_some() || !self.indirect_tx_queue.contains_key(&device_ieee))
        {
            self.push_src_match_remove_short_immediate(short_addr);
        }
        let displaced_ieee = self.short_to_ieee.insert(short_addr, device_ieee);
        if let Some(old_ieee) = displaced_ieee {
            if old_ieee != device_ieee {
                self.cleanup_displaced_ieee_binding(
                    short_addr,
                    old_ieee,
                    device_ieee,
                    evicted_short.is_some(),
                );
            }
        }
        if let Some(old_short) = evicted_short {
            self.cleanup_evicted_short_binding(old_short, short_addr, device_ieee);
        }
        true
    }

    #[cold]
    #[inline(never)]
    fn cleanup_displaced_ieee_binding(
        &mut self,
        short_addr: u16,
        old_ieee: u64,
        device_ieee: u64,
        had_evicted_short: bool,
    ) {
        let mut remove_old_rec = false;
        if let Some(old_rec) = self.devices.get_mut(&old_ieee) {
            if old_rec.short_addr == short_addr {
                old_rec.short_addr = SHORT_ADDR_UNKNOWN;
                remove_old_rec = old_rec.is_empty();
            }
        }
        if remove_old_rec {
            self.devices.remove(&old_ieee);
            self.prev_nwk_incoming_fc.remove(&old_ieee);
            self.pending_tclk_keys.remove(&old_ieee);
        }
        self.neighbors.remove(short_addr);
        self.source_routes.invalidate_addr(short_addr);
        self.neighbor_link_costs.remove(&short_addr);
        self.passively_seeded_neighbors.remove(&short_addr);
        self.end_device_timeouts.remove(&short_addr);
        self.sleepy_neighbors.remove(&short_addr);
        self.remove_end_device_child(old_ieee);
        self.aps_dup_table.remove_src(short_addr);
        self.clear_aps_frag_slots_for(short_addr, Some(old_ieee));
        self.shaper.purge_device(short_addr);
        self.pending_join_timeouts.remove(&old_ieee);
        self.clear_pending_tunnel_retry(old_ieee);
        self.clear_pending_direct_followup(old_ieee);
        self.pending_rejoin_sleepy.remove(&old_ieee);
        self.clear_aged_out_child(old_ieee);
        self.pending_tclk_cmd_retries
            .retain(|r| r.src_short != short_addr);
        self.pending_aps_enc_acks
            .retain(|r| r.dst_short != short_addr);
        self.last_confirm_keys.retain(|&(s, _, _)| s != short_addr);
        if self.remove_indirect_tx_entry(old_ieee) {
            if had_evicted_short || !self.indirect_tx_queue.contains_key(&device_ieee) {
                self.push_src_match_remove_short_immediate(short_addr);
            }
            self.push_src_match_remove_ext_immediate(old_ieee);
            self.push_remove_rejoin_poll_aliases_immediate(old_ieee);
        }
    }

    #[cold]
    #[inline(never)]
    fn cleanup_evicted_short_binding(&mut self, old_short: u16, new_short: u16, device_ieee: u64) {
        self.neighbors.remove(old_short);
        self.source_routes.invalidate_addr(old_short);
        self.neighbor_link_costs.remove(&old_short);
        self.passively_seeded_neighbors.remove(&old_short);
        self.end_device_timeouts.remove(&old_short);
        self.sleepy_neighbors.remove(&old_short);
        self.aps_dup_table.remove_src(old_short);
        self.clear_aps_frag_slots_for(old_short, Some(device_ieee));
        self.shaper.purge_device(old_short);
        if let Some(pjt) = self.pending_join_timeouts.get_mut(&device_ieee) {
            if pjt.device_short == old_short {
                pjt.device_short = new_short;
            }
        }
        self.pending_tclk_cmd_retries
            .retain(|r| r.src_short != old_short);
        self.pending_aps_enc_acks
            .retain(|r| r.dst_short != old_short);
        self.last_confirm_keys.retain(|&(s, _, _)| s != old_short);
        if self.remove_indirect_tx_entry(device_ieee) {
            self.push_src_match_remove_short_immediate(old_short);
            self.push_src_match_remove_ext_immediate(device_ieee);
            self.push_remove_rejoin_poll_aliases_immediate(device_ieee);
        }
    }

    /// Return `true` if `short_addr` belongs to at least one registered Zigbee group.
    pub fn is_in_registered_group(&self, short_addr: u16) -> bool {
        #[cfg(feature = "multipan-shaper")]
        {
            self.shaper.is_in_registered_group(short_addr)
        }
        #[cfg(not(feature = "multipan-shaper"))]
        {
            let _ = short_addr;
            false
        }
    }

    pub fn in_flight_count(&self) -> usize {
        self.shaper.in_flight_count()
    }

    /// Cancel an in-flight APS-ACK-requested unicast (e.g., on direct 1-hop `MAC_NO_ACK`,,
    /// or NCP 15 s `PendingAfConfirm` timeout) and purge any matching buffered indirect TX entry
    /// (syncing RCP `MacSrcMatch` when emptied) so no phantom command is delivered after
    /// `ApsNoAck`.
    pub fn cancel_in_flight_unicast(&mut self, dst_addr: u16, aps_counter: u8) {
        self.shaper.abort_in_flight(dst_addr, aps_counter);
        self.clear_tx_frag_slot(dst_addr, aps_counter);
        self.cancel_pending_aps_enc_ack(dst_addr, aps_counter);
        if let Some(&dst_ieee) = self.short_to_ieee.get(&dst_addr) {
            self.retain_indirect_tx_for_ieee(dst_ieee, true, |entry| {
                entry.aps_counter != Some(aps_counter)
            });
        }
    }

    /// Accelerate the next retry of an in-flight APS unicast transaction (e.g. on RCP
    /// `CCA_FAILURE`/`DROPPED`/`BUSY` or `NO_ACK`).
    pub fn accelerate_in_flight_retry(
        &mut self,
        dst_addr: u16,
        aps_counter: u8,
        delay_us: u64,
        count_as_cca_backoff: bool,
        now_us: u64,
    ) -> bool {
        self.shaper.accelerate_in_flight_retry(
            dst_addr,
            aps_counter,
            delay_us,
            count_as_cca_backoff,
            now_us,
        )
    }

    /// Return the earliest timestamp (in microseconds) when [`Self::tick_with`] has
    /// scheduled work to emit or expire, or `None` when idle.
    pub fn next_wakeup_us(&self, now_us: u64) -> Option<u64> {
        if !self.immediate_tx.lens.is_empty() {
            return Some(now_us);
        }
        let mut earliest = self.shaper.next_wakeup_us(now_us);
        let mut consider = |ts: u64| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(ts),
                None => ts,
            });
        };
        for item in &self.pending_direct_followups {
            consider(item.next_tx_us);
        }
        for item in &self.delayed_broadcast_relays {
            consider(item.due_us);
        }
        for item in &self.pending_tclk_cmd_retries {
            consider(item.next_retry_us);
        }
        for item in &self.pending_tunnel_retries {
            consider(item.next_retry_us);
        }
        for item in &self.pending_aps_enc_acks {
            consider(item.next_retry_us);
        }
        for item in &self.pending_passive_acks {
            consider(item.next_retry_us);
        }
        for item in self.pending_join_timeouts.values() {
            consider(item.deadline_us);
        }
        if !self.indirect_tx_queue.is_empty() && self.next_indirect_tx_expiry_us != u64::MAX {
            consider(self.next_indirect_tx_expiry_us);
        }
        if self.periodic_link_status_enabled {
            consider(self.next_link_status_due_us.unwrap_or(now_us));
            if let Some(warmup_due) = self.link_status_warmup_due_us {
                consider(warmup_due);
            }
        }
        if self.config.mtorr_period_us.is_some_and(|p| p > 0) {
            consider(self.next_mtorr_due_us.unwrap_or(now_us));
        }
        if !self.end_device_children.is_empty() {
            consider(self.next_child_aging_due_us);
        }
        earliest.map(|ts| ts.max(now_us))
    }

    /// Return the last recorded incoming NWK frame counter for `short_addr` (0 if unknown).
    pub fn device_incoming_nwk_fc(&self, short_addr: u16) -> u32 {
        self.short_to_ieee
            .get(&short_addr)
            .and_then(|ieee| self.devices.get(ieee))
            .map_or(0, |r| r.incoming_nwk_fc)
    }

    /// Drain `(dst_addr, aps_counter)` pairs for unicasts whose APS ACK retries were exhausted
    /// during [`Self::tick_with`] (`ZApsNoAck`).
    pub fn drain_aps_tx_failures(&mut self) -> Vec<(u16, u8)> {
        core::mem::take(&mut self.aps_tx_failures)
    }

    fn record_aps_tx_failure(&mut self, dst_addr: u16, aps_counter: u8) {
        if self.aps_tx_failures.len() >= MAX_APS_TX_FAILURES {
            self.aps_tx_failures.remove(0);
        }
        self.aps_tx_failures.push((dst_addr, aps_counter));
    }

    /// Drain all pending [`crate::storm_shaper::CanceledTxConfirm`] notifications for
    /// `ack_request == true` unicasts and non-ACK unicasts / APS broadcasts superseded,
    /// buffered, purged, or failed inside [`StormShaper`] or host indirect-TX diversion.
    pub fn take_canceled_tx_confirms(&mut self) -> Vec<crate::storm_shaper::CanceledTxConfirm> {
        self.shaper.take_canceled_tx_confirms()
    }

    /// Advance the host state machine to `now_us` and emit all ready Spinel `IID 1` frames
    /// to `emit`, using a stack `[u8; 3 + MAX_PSDU_LEN]` buffer to avoid per-frame heap
    /// allocations on scheduled TX paths.
    pub fn tick_with(&mut self, now_us: u64, mut emit: impl FnMut(&[u8])) {
        self.tick_with_burst_cap(now_us, usize::MAX, &mut emit);
    }

    /// Variant of [`Self::tick_with`] that caps the number of `immediate_tx` frames drained in
    /// one flush burst (e.g., 12 frames for MG24's 16-slot `zigbee_normal` arbiter queue).
    pub fn tick_with_burst_cap(
        &mut self,
        now_us: u64,
        max_immediate: usize,
        mut emit: impl FnMut(&[u8]),
    ) {
        self.tick_with_burst_cap_meta(now_us, max_immediate, |frame, _| emit(frame));
    }

    /// Variant of [`Self::tick_with_burst_cap`] that provides exact [`SpinelTxMeta`] per emitted
    /// frame for Spinel TID correlation.
    pub fn tick_with_burst_cap_meta(
        &mut self,
        now_us: u64,
        max_immediate: usize,
        emit: impl FnMut(&[u8], SpinelTxMeta),
    ) {
        self.tick_with_burst_cap_and_shaper_meta(now_us, max_immediate, true, emit);
    }

    /// Variant of [`Self::tick_with_burst_cap_meta`] that optionally pauses `StormShaper` emission
    /// (`allow_shaper = false`) when all 15 Spinel TX TIDs are in flight, while still draining
    /// fire-and-forget `immediate_tx` (`TID = 0`) frames.
    #[inline]
    pub fn tick_with_burst_cap_and_shaper_meta(
        &mut self,
        now_us: u64,
        max_immediate: usize,
        allow_shaper: bool,
        mut emit: impl FnMut(&[u8], SpinelTxMeta),
    ) {
        self.tick_with_burst_cap_and_shaper_meta_dyn(
            now_us,
            max_immediate,
            allow_shaper,
            &mut emit,
        );
    }

    #[cold]
    #[inline(never)]
    fn tick_pending_tclk_cmd_retries(&mut self, now_us: u64) {
        let mut ck_idx = 0usize;
        let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
        while ck_idx < self.pending_tclk_cmd_retries.len() {
            if now_us >= self.pending_tclk_cmd_retries[ck_idx].next_retry_us {
                let src_short = self.pending_tclk_cmd_retries[ck_idx].src_short;
                let aps_counter = self.pending_tclk_cmd_retries[ck_idx].aps_counter;
                let relay_override = self.pending_tclk_cmd_retries[ck_idx].relay_override;
                let relay_override_len =
                    usize::from(self.pending_tclk_cmd_retries[ck_idx].relay_override_len)
                        .min(relay_override.len());
                if relay_override_len == 0
                    && self
                        .short_to_ieee
                        .get(&src_short)
                        .copied()
                        .is_some_and(|dst_ieee| {
                            self.has_unexpired_indirect_aps_counter(dst_ieee, aps_counter, now_us)
                        })
                {
                    self.pending_tclk_cmd_retries[ck_idx].next_retry_us =
                        now_us.saturating_add(TCLK_CMD_RETRY_INTERVAL_US);
                    ck_idx += 1;
                    continue;
                }
                let retries_left = self.pending_tclk_cmd_retries[ck_idx]
                    .retries_left
                    .saturating_sub(1);
                let aps_bytes = if retries_left == 0 {
                    self.pending_tclk_cmd_retries.remove(ck_idx).aps_bytes
                } else {
                    self.pending_tclk_cmd_retries[ck_idx].retries_left = retries_left;
                    self.pending_tclk_cmd_retries[ck_idx].next_retry_us =
                        now_us.saturating_add(TCLK_CMD_RETRY_INTERVAL_US);
                    let cloned = self.pending_tclk_cmd_retries[ck_idx].aps_bytes.clone();
                    ck_idx += 1;
                    cloned
                };
                if relay_override_len > 0 {
                    if let Ok(len) = self.build_encrypted_nwk_data_spinel_with_relays_into(
                        src_short,
                        true,
                        Some(&relay_override[..relay_override_len]),
                        &aps_bytes,
                        &mut spinel_buf,
                    ) {
                        self.push_immediate_tx_slice(&spinel_buf[..len]);
                    }
                } else {
                    if retries_left <= TCLK_CMD_MAX_RETRIES.saturating_sub(2) {
                        let had_route = self.source_routes.get(src_short).is_some();
                        let promoted = if self
                            .neighbors
                            .get(src_short)
                            .is_some_and(|n| n.outgoing_cost > 0)
                        {
                            self.source_routes.failover(src_short)
                        } else {
                            self.source_routes.failover_if_backup(src_short)
                        };
                        if had_route && !promoted {
                            self.maybe_enqueue_failover_mtorr(now_us);
                        }
                    }
                    if let Ok(frame) =
                        self.build_encrypted_nwk_data_spinel(src_short, true, &aps_bytes)
                    {
                        self.enqueue_reply_spinel_with_aps_counter(
                            src_short,
                            frame,
                            now_us,
                            Some(aps_counter),
                        );
                    }
                }
            } else {
                ck_idx += 1;
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn tick_pending_tunnel_retries(&mut self, now_us: u64) {
        let mut tr_idx = 0usize;
        let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
        while tr_idx < self.pending_tunnel_retries.len() {
            if now_us >= self.pending_tunnel_retries[tr_idx].next_retry_us {
                let entry = self.pending_tunnel_retries.remove(tr_idx);
                let still_needed = if entry.require_pending_join_timeout {
                    self.pending_join_timeouts
                        .get(&entry.device_ieee)
                        .is_some_and(|p| now_us < p.deadline_us)
                } else {
                    true
                };
                if still_needed && entry.retries_left > 0 {
                    if let Ok(len) = self.build_encrypted_nwk_data_spinel_into(
                        entry.parent_short,
                        true,
                        &entry.outer_aps_bytes,
                        &mut spinel_buf,
                    ) {
                        self.push_immediate_tx_slice(&spinel_buf[..len]);
                    }
                }
            } else {
                tr_idx += 1;
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn tick_pending_direct_followups(&mut self, now_us: u64) {
        let mut idx = 0usize;
        let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
        while idx < self.pending_direct_followups.len() {
            if now_us >= self.pending_direct_followups[idx].next_tx_us {
                if self.pending_direct_followups[idx].initial_sent
                    && self.pending_direct_followups[idx].psdu.len() >= 5
                {
                    let dsn = self.alloc_mac_seq();
                    let psdu = &mut self.pending_direct_followups[idx].psdu;
                    let body_len = psdu.len() - 2;
                    psdu[2] = dsn;
                    let fcs = ieee802154_core::crc::ieee802154_fcs(&psdu[..body_len]);
                    psdu[body_len..].copy_from_slice(&fcs.to_le_bytes());
                }
                let psdu_len = self.pending_direct_followups[idx].psdu.len();
                let mut psdu_copy = [0u8; MAX_PSDU_LEN];
                if psdu_len <= MAX_PSDU_LEN {
                    psdu_copy[..psdu_len].copy_from_slice(&self.pending_direct_followups[idx].psdu);
                    if let Ok(len) =
                        self.encode_stream_raw_psdu_into(&psdu_copy[..psdu_len], &mut spinel_buf)
                    {
                        self.push_immediate_tx_slice(&spinel_buf[..len]);
                    }
                    psdu_copy[..psdu_len].zeroize();
                }
                let entry = &mut self.pending_direct_followups[idx];
                entry.initial_sent = true;
                if entry.retries_left == 0 {
                    self.pending_direct_followups.remove(idx);
                    continue;
                }
                entry.retries_left -= 1;
                entry.next_tx_us = now_us.saturating_add(DIRECT_FOLLOWUP_RETRY_INTERVAL_US);
            }
            idx += 1;
        }
    }

    #[cold]
    #[inline(never)]
    fn tick_pending_aps_enc_acks(&mut self, now_us: u64) {
        let mut idx = 0usize;
        let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
        while idx < self.pending_aps_enc_acks.len() {
            if now_us >= self.pending_aps_enc_acks[idx].next_retry_us {
                let dst_short = self.pending_aps_enc_acks[idx].dst_short;
                let aps_counter = self.pending_aps_enc_acks[idx].aps_counter;
                let is_sleepy = self.is_sleepy_reply_target(dst_short, now_us);
                if is_sleepy
                    && self
                        .short_to_ieee
                        .get(&dst_short)
                        .copied()
                        .is_some_and(|dst_ieee| {
                            self.has_unexpired_indirect_aps_counter(dst_ieee, aps_counter, now_us)
                        })
                {
                    self.pending_aps_enc_acks[idx].next_retry_us =
                        now_us.saturating_add(APS_ENC_ACK_RETRY_INTERVAL_US);
                    idx += 1;
                    continue;
                }
                if self.pending_aps_enc_acks[idx].retries_left == 0 {
                    self.pending_aps_enc_acks.remove(idx);
                    self.record_aps_tx_failure(dst_short, aps_counter);
                    if let Some(&dst_ieee) = self.short_to_ieee.get(&dst_short) {
                        self.retain_indirect_tx_for_ieee(dst_ieee, true, |entry| {
                            entry.aps_counter != Some(aps_counter)
                        });
                    }
                    continue;
                }
                self.pending_aps_enc_acks[idx].retries_left -= 1;
                self.pending_aps_enc_acks[idx].next_retry_us =
                    now_us.saturating_add(APS_ENC_ACK_RETRY_INTERVAL_US);
                let skip_routing = self.pending_aps_enc_acks[idx].skip_routing;
                let radius = self.pending_aps_enc_acks[idx].radius;
                let aps_len = self.pending_aps_enc_acks[idx].aps_bytes.len();
                let mut aps_copy = [0u8; MAX_PSDU_LEN];
                if aps_len <= MAX_PSDU_LEN {
                    aps_copy[..aps_len].copy_from_slice(&self.pending_aps_enc_acks[idx].aps_bytes);
                    if let Ok(len) = self.build_encrypted_nwk_data_spinel_with_ieee_radius_inner(
                        dst_short,
                        None,
                        None,
                        true,
                        skip_routing,
                        None,
                        radius,
                        &aps_copy[..aps_len],
                        &mut spinel_buf,
                    ) {
                        if is_sleepy && len > 3 {
                            if let Some(&dst_ieee) = self.short_to_ieee.get(&dst_short) {
                                let was_empty = self.indirect_tx_len(dst_ieee) == 0;
                                if self.enqueue_indirect_tx_inner(
                                    dst_ieee,
                                    spinel_buf[3..len].to_vec(),
                                    now_us,
                                    Some(aps_counter),
                                ) && was_empty
                                {
                                    self.push_src_match_insert_immediate(dst_ieee);
                                }
                            }
                        } else {
                            self.push_immediate_tx_slice(&spinel_buf[..len]);
                        }
                    }
                    aps_copy[..aps_len].zeroize();
                }
            }
            idx += 1;
        }
    }

    #[cold]
    #[inline(never)]
    fn drain_delayed_broadcast_relays(
        &mut self,
        now_us: u64,
        remaining_budget: &mut usize,
        emit: &mut dyn FnMut(&[u8], SpinelTxMeta),
    ) {
        let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
        let mut r_idx = 0usize;
        while r_idx < self.delayed_broadcast_relays.len() && *remaining_budget > 0 {
            if now_us >= self.delayed_broadcast_relays[r_idx].due_us {
                let relay = self.delayed_broadcast_relays.remove(r_idx);
                if let Ok(len) = self.encrypt_and_wrap_broadcast_spinel_into(
                    &relay.nwk_hdr,
                    &relay.nwk_payload,
                    &mut spinel_buf,
                ) {
                    self.last_coord_bcast_us = Some(now_us);
                    emit(&spinel_buf[..len], SpinelTxMeta::Other);
                    *remaining_budget = remaining_budget.saturating_sub(1);
                    if relay.passive_ack {
                        self.register_pending_passive_ack(
                            relay.nwk_hdr,
                            relay.nwk_payload,
                            relay.expected_relayers,
                            relay.quorum_remaining,
                            now_us,
                        );
                    }
                }
                continue;
            }
            r_idx += 1;
        }
    }

    #[cold]
    #[inline(never)]
    fn drain_pending_passive_acks(
        &mut self,
        now_us: u64,
        remaining_budget: &mut usize,
        emit: &mut dyn FnMut(&[u8], SpinelTxMeta),
    ) {
        let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
        let mut payload_buf = [0u8; MAX_PSDU_LEN];
        let mut idx = 0usize;
        while idx < self.pending_passive_acks.len() && *remaining_budget > 0 {
            if now_us >= self.pending_passive_acks[idx].next_retry_us {
                let nwk_hdr = self.pending_passive_acks[idx].nwk_hdr.clone();
                let payload_len = self.pending_passive_acks[idx]
                    .nwk_payload
                    .len()
                    .min(MAX_PSDU_LEN);
                payload_buf[..payload_len]
                    .copy_from_slice(&self.pending_passive_acks[idx].nwk_payload[..payload_len]);
                if let Ok(len) = self.encrypt_and_wrap_broadcast_spinel_into(
                    &nwk_hdr,
                    &payload_buf[..payload_len],
                    &mut spinel_buf,
                ) {
                    self.last_coord_bcast_us = Some(now_us);
                    emit(&spinel_buf[..len], SpinelTxMeta::Other);
                    *remaining_budget = remaining_budget.saturating_sub(1);
                }
                self.pending_passive_acks[idx].retries_left = self.pending_passive_acks[idx]
                    .retries_left
                    .saturating_sub(1);
                if self.pending_passive_acks[idx].retries_left == 0 {
                    self.pending_passive_acks.remove(idx);
                    continue;
                }
                self.pending_passive_acks[idx].next_retry_us =
                    now_us.saturating_add(crate::nwk::NWK_PASSIVE_ACK_TIMEOUT_US);
            }
            idx += 1;
        }
    }

    fn tick_with_burst_cap_and_shaper_meta_dyn(
        &mut self,
        now_us: u64,
        max_immediate: usize,
        allow_shaper: bool,
        emit: &mut dyn FnMut(&[u8], SpinelTxMeta),
    ) {
        if self.boot_time_us.is_none() {
            self.boot_time_us = Some(now_us);
        }
        self.last_tick_us = self.last_tick_us.max(now_us);
        self.rebase_restored_children(now_us);
        self.rebase_restored_routes(now_us);
        self.expire_aps_frag_slots(now_us);
        self.tick_tclk_timeouts(now_us);
        if !self.pending_tclk_cmd_retries.is_empty() {
            self.tick_pending_tclk_cmd_retries(now_us);
        }
        if !self.pending_tunnel_retries.is_empty() {
            self.tick_pending_tunnel_retries(now_us);
        }
        if !self.pending_direct_followups.is_empty() {
            self.tick_pending_direct_followups(now_us);
        }
        if !self.end_device_children.is_empty() && now_us >= self.next_child_aging_due_us {
            self.tick_child_aging(now_us);
        }
        if self.periodic_link_status_enabled
            && (self.next_link_status_due_us.is_none_or(|due| now_us >= due)
                || self
                    .link_status_warmup_due_us
                    .is_some_and(|due| now_us >= due))
        {
            self.tick_link_status(now_us);
        }
        if self.config.mtorr_period_us.is_some_and(|p| p > 0)
            && self.next_mtorr_due_us.is_none_or(|due| now_us >= due)
        {
            self.tick_mtorr(now_us);
        }
        let expired_src_match =
            if !self.indirect_tx_queue.is_empty() && now_us >= self.next_indirect_tx_expiry_us {
                self.expire_indirect_tx(now_us)
            } else {
                Vec::new()
            };
        let mut scheduled = core::mem::take(&mut self.scheduled_scratch);
        scheduled.clear();
        if allow_shaper {
            self.shaper.tick_host_into(now_us, &mut scheduled);
        }
        if !self.pending_aps_enc_acks.is_empty() {
            self.tick_pending_aps_enc_acks(now_us);
        }

        let drained_first = self
            .immediate_tx
            .drain_up_to(max_immediate, |f| emit(f, SpinelTxMeta::Other));
        let remaining_budget = max_immediate.saturating_sub(drained_first);
        for frame in expired_src_match {
            emit(&frame, SpinelTxMeta::Other);
        }

        if !scheduled.is_empty() {
            let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
            for item in scheduled.drain(..) {
                match item {
                    HostScheduledTx::GroupcastOnOff { group_id, on } => {
                        if let Ok(len) = self.build_groupcast_on_off_spinel_into(
                            group_id,
                            on,
                            now_us,
                            &mut spinel_buf,
                        ) {
                            self.last_coord_bcast_us = Some(now_us);
                            emit(&spinel_buf[..len], SpinelTxMeta::Other);
                        }
                    }
                    HostScheduledTx::GroupcastZcl {
                        group_id,
                        src_ep,
                        cmd,
                    } => {
                        if let Ok(len) = self.build_groupcast_zcl_spinel_into(
                            group_id,
                            src_ep,
                            &cmd,
                            now_us,
                            &mut spinel_buf,
                        ) {
                            self.last_coord_bcast_us = Some(now_us);
                            emit(&spinel_buf[..len], SpinelTxMeta::Other);
                        }
                    }
                    HostScheduledTx::RouteFailover(dst_addr) => {
                        if self.is_sleepy_reply_target(dst_addr, now_us) {
                            continue;
                        }
                        self.prune_asymmetric_backups_for(dst_addr);
                        let primary_first_hop_asymmetric = self
                            .source_routes
                            .get(dst_addr)
                            .map(|e| e.relays.as_slice().last().copied().unwrap_or(dst_addr))
                            .is_some_and(|first_hop| {
                                self.neighbors
                                    .get(first_hop)
                                    .is_some_and(|n| n.outgoing_cost == 0)
                            });
                        let has_backup = if self
                            .neighbors
                            .get(dst_addr)
                            .is_some_and(|n| n.outgoing_cost > 0)
                        {
                            self.source_routes.failover(dst_addr)
                        } else {
                            self.source_routes
                                .failover_or_drop_dead_sole(dst_addr, primary_first_hop_asymmetric)
                        };
                        if !has_backup && !self.is_sleepy_direct_neighbor(dst_addr) {
                            self.maybe_enqueue_failover_mtorr(now_us);
                        }
                    }
                    HostScheduledTx::InFlightUnicast {
                        dst_addr,
                        aps_counter,
                    } => {
                        let sleepy_ieee = if self.is_sleepy_reply_target(dst_addr, now_us) {
                            self.short_to_ieee.get(&dst_addr).copied()
                        } else {
                            None
                        };
                        if let Some(dst_ieee) = sleepy_ieee {
                            if self.has_unexpired_indirect_aps_counter(
                                dst_ieee,
                                aps_counter,
                                now_us,
                            ) {
                                self.shaper
                                    .defer_in_flight_retry(dst_addr, aps_counter, now_us);
                                continue;
                            }
                        }
                        match self.build_in_flight_unicast_spinel_into(
                            dst_addr,
                            aps_counter,
                            &mut spinel_buf,
                        ) {
                            Ok(len) => {
                                // Automatic indirect routing ONLY for direct neighbors with !rx_on_when_idle.
                                if let Some(dst_ieee) = sleepy_ieee {
                                    if len > 3 {
                                        let was_empty = self.indirect_tx_len(dst_ieee) == 0;
                                        if self.enqueue_indirect_tx_inner(
                                            dst_ieee,
                                            spinel_buf[3..len].to_vec(),
                                            now_us,
                                            Some(aps_counter),
                                        ) && was_empty
                                        {
                                            self.push_src_match_insert_immediate(dst_ieee);
                                        }
                                        continue;
                                    }
                                }
                                emit(
                                    &spinel_buf[..len],
                                    SpinelTxMeta::InFlightUnicast {
                                        dst_addr,
                                        aps_counter,
                                    },
                                );
                            }
                            Err(HostError::ApsZcl(ApsZclError::BufferTooSmall)) => {
                                // Transient APS fragmentation TX slot-busy condition: keep the
                                // unicast in `StormShaper::in_flight` so it retries once a TX
                                // frag slot frees up.
                            }
                            Err(_) => {
                                self.shaper.abort_in_flight(dst_addr, aps_counter);
                                self.clear_tx_frag_slot(dst_addr, aps_counter);
                                self.record_aps_tx_failure(dst_addr, aps_counter);
                            }
                        }
                    }
                    HostScheduledTx::ApsTxFailed {
                        dst_addr,
                        aps_counter,
                    } => {
                        self.clear_tx_frag_slot(dst_addr, aps_counter);
                        self.record_aps_tx_failure(dst_addr, aps_counter);
                    }
                    HostScheduledTx::UnicastNoAck(tx) => {
                        let dst_addr = tx.dst_addr;
                        let aps_counter = tx.aps_counter;
                        let sleepy_ieee = if self.is_sleepy_reply_target(dst_addr, now_us) {
                            self.short_to_ieee.get(&dst_addr).copied()
                        } else {
                            None
                        };
                        match self.build_unicast_tx_spinel_into(&tx, &mut spinel_buf) {
                            Ok(len) => {
                                if let Some(dst_ieee) = sleepy_ieee {
                                    if len > 3 {
                                        let was_empty = self.indirect_tx_len(dst_ieee) == 0;
                                        let enqueued = self.enqueue_indirect_tx_inner(
                                            dst_ieee,
                                            spinel_buf[3..len].to_vec(),
                                            now_us,
                                            Some(aps_counter),
                                        );
                                        if enqueued && was_empty {
                                            self.push_src_match_insert_immediate(dst_ieee);
                                        }
                                        if !enqueued {
                                            self.shaper.record_canceled_tx_confirm(
                                                crate::storm_shaper::CanceledTxConfirm {
                                                    is_ack: false,
                                                    is_broadcast: false,
                                                    dst_addr,
                                                    aps_counter,
                                                    is_superseded: false,
                                                },
                                            );
                                        }
                                        continue;
                                    }
                                }
                                emit(
                                    &spinel_buf[..len],
                                    SpinelTxMeta::UnicastNoAck {
                                        dst_addr,
                                        aps_counter,
                                    },
                                );
                            }
                            Err(_) => {
                                self.shaper.record_canceled_tx_confirm(
                                    crate::storm_shaper::CanceledTxConfirm {
                                        is_ack: false,
                                        is_broadcast: false,
                                        dst_addr,
                                        aps_counter,
                                        is_superseded: false,
                                    },
                                );
                            }
                        }
                    }
                    HostScheduledTx::Broadcast(bcast) => {
                        let aps_counter = if !bcast.is_nwk_command {
                            ApsHeader::parse(&bcast.payload)
                                .ok()
                                .map(|(h, _)| h.aps_counter)
                        } else {
                            None
                        };
                        match self.build_broadcast_spinel_into(
                            &bcast,
                            now_us,
                            true,
                            &mut spinel_buf,
                        ) {
                            Ok(len) => {
                                emit(&spinel_buf[..len], SpinelTxMeta::Broadcast { aps_counter });
                                if bcast.is_nwk_command
                                    && bcast.payload.first()
                                        == Some(&crate::nwk::NWK_CMD_LINK_STATUS)
                                    && !self.pending_link_status_chunks.is_empty()
                                {
                                    let next_payload = self.pending_link_status_chunks.remove(0);
                                    if !self.shaper.enqueue_broadcast(
                                        crate::storm_shaper::BroadcastTx {
                                            dst_addr: crate::nwk::NWK_BROADCAST_ROUTERS,
                                            is_nwk_command: true,
                                            radius: 1,
                                            payload: next_payload,
                                        },
                                    ) {
                                        self.pending_link_status_chunks.clear();
                                    }
                                }
                            }
                            Err(_) => {
                                if bcast.is_nwk_command
                                    && bcast.payload.first()
                                        == Some(&crate::nwk::NWK_CMD_LINK_STATUS)
                                {
                                    self.pending_link_status_chunks.clear();
                                }
                                if let Some(cnt) = aps_counter {
                                    self.shaper.record_canceled_tx_confirm(
                                        crate::storm_shaper::CanceledTxConfirm {
                                            is_ack: false,
                                            is_broadcast: true,
                                            dst_addr: 0,
                                            aps_counter: cnt,
                                            is_superseded: false,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        let drained_second = self
            .immediate_tx
            .drain_up_to(remaining_budget, |f| emit(f, SpinelTxMeta::Other));
        let mut remaining_budget = remaining_budget.saturating_sub(drained_second);
        // Drain jittered NWK broadcast relays (`05-3474-23` §3.6.6 `nwkcMaxBroadcastJitter` = 64 ms).
        if remaining_budget > 0 && !self.delayed_broadcast_relays.is_empty() {
            self.drain_delayed_broadcast_relays(now_us, &mut remaining_budget, emit);
        }
        // Drain NWK broadcast passive-ACK retries (`05-3474-23` §3.6.6, `nwkPassiveAckTimeout` = 500 ms).
        if remaining_budget > 0 && !self.pending_passive_acks.is_empty() {
            self.drain_pending_passive_acks(now_us, &mut remaining_budget, emit);
        }
        self.scheduled_scratch = scheduled;
    }

    /// Advance timers and emit raw IEEE 802.15.4 MAC PSDU frames (`psdu`, `channel`, `ack_req`,
    /// `meta`) directly to `emit` without Spinel framing, skipping any non-`StreamRaw` control
    /// frames. Zero per-frame heap allocation.
    #[cfg(feature = "radio-direct")]
    pub fn tick_raw_mac_tx_with_burst_cap(
        &mut self,
        now_us: u64,
        max_immediate: usize,
        mut emit: impl FnMut(&[u8], u8, bool, SpinelTxMeta),
    ) {
        let channel = self.config.channel;
        let mut cb = |frame: &[u8], meta: SpinelTxMeta| {
            if frame.len() > 3
                && frame[1] == spinel_rcp::SPINEL_CMD_PROP_VALUE_SET
                && frame[2] == spinel_rcp::SPINEL_PROP_STREAM_RAW
            {
                let psdu = &frame[3..];
                let ack_req = psdu.first().is_some_and(|&fcf0| (fcf0 & 0x20) != 0);
                emit(psdu, channel, ack_req, meta);
            }
        };
        self.tick_with_burst_cap_and_shaper_meta_dyn(now_us, max_immediate, true, &mut cb);
    }

    /// Advance timers and drain all ready raw IEEE 802.15.4 MAC PSDU frames (plus channel and
    /// MAC `ack_req` flag) into `out` without Spinel headers.
    #[cfg(feature = "radio-direct")]
    pub fn drain_raw_mac_tx_into(
        &mut self,
        now_us: u64,
        max_immediate: usize,
        out: &mut Vec<RawMacTx>,
    ) {
        self.tick_raw_mac_tx_with_burst_cap(
            now_us,
            max_immediate,
            |psdu, channel, ack_req, meta| {
                out.push(RawMacTx {
                    psdu: psdu.to_vec(),
                    channel,
                    ack_req,
                    meta,
                });
            },
        );
    }

    /// Advance timers and return all ready raw IEEE 802.15.4 MAC PSDU frames (plus channel and
    /// MAC `ack_req` flag) without Spinel headers.
    #[cfg(feature = "radio-direct")]
    pub fn drain_raw_mac_tx(&mut self, now_us: u64, max_immediate: usize) -> Vec<RawMacTx> {
        let mut out = Vec::new();
        self.drain_raw_mac_tx_into(now_us, max_immediate, &mut out);
        out
    }

    /// Populate caller-owned buffers with the sorted, deduplicated `(short_addrs, ext_addrs)`
    /// sets that currently have pending indirect TX frames (including `rejoin_poll_aliases`)
    /// without allocating new `Vec`s.
    pub fn fill_indirect_tx_src_match_addrs(
        &self,
        short_out: &mut Vec<u16>,
        ext_out: &mut Vec<u64>,
    ) {
        short_out.clear();
        ext_out.clear();
        for (&ieee, queue) in &self.indirect_tx_queue {
            if queue.is_empty() {
                continue;
            }
            ext_out.push(ieee);
            if let Some(short_addr) = self.ieee_to_short(ieee) {
                if !short_out.contains(&short_addr) {
                    short_out.push(short_addr);
                }
            }
        }
        for &alias_short in self.rejoin_poll_aliases.keys() {
            if !short_out.contains(&alias_short) {
                short_out.push(alias_short);
            }
        }
        short_out.sort_unstable();
    }

    /// Return the sorted, deduplicated `(short_addrs, ext_addrs)` sets that currently have
    /// pending indirect TX frames (including `rejoin_poll_aliases`) and therefore require
    /// IEEE 802.15.4 hardware Frame-Pending (`FPB = 1`) source matching.
    pub fn indirect_tx_src_match_addrs(&self) -> (Vec<u16>, Vec<u64>) {
        let mut short_entries: Vec<u16> = Vec::new();
        let mut ext_entries: Vec<u64> = Vec::new();
        self.fill_indirect_tx_src_match_addrs(&mut short_entries, &mut ext_entries);
        (short_entries, ext_entries)
    }

    /// Re-emit `MAC_SRC_MATCH_SHORT_ENTRIES` and `MAC_SRC_MATCH_EXT_ENTRIES` insert frames for
    /// all active `indirect_tx_queue` targets and `rejoin_poll_aliases` after an unsolicited RCP
    /// reset.
    #[cfg(feature = "radio-spinel")]
    pub fn recovery_src_match_frames(&mut self) -> Vec<Vec<u8>> {
        let (short_entries, ext_entries) = self.indirect_tx_src_match_addrs();
        let mut frames = Vec::with_capacity(short_entries.len() + ext_entries.len());
        for short_addr in short_entries {
            frames.push(self.encode_spinel_insert(
                SpinelProp::MacSrcMatchShortEntries,
                &short_addr.to_le_bytes(),
            ));
        }
        for ieee in ext_entries {
            frames.push(
                self.encode_spinel_insert(SpinelProp::MacSrcMatchExtEntries, &ieee.to_be_bytes()),
            );
        }
        frames
    }

    /// Configure BDB `bdbTrustCenterRequireKeyExchange` (`13-0402` §10.2.5 / `SWRA198` §3.13.1.8).
    pub fn set_tc_require_key_exchange(&mut self, require: bool) {
        self.config.tc_require_key_exchange = require;
    }

    /// Return current `bdbTrustCenterRequireKeyExchange` policy flag.
    pub const fn tc_require_key_exchange(&self) -> bool {
        self.config.tc_require_key_exchange
    }

    /// Return `(request, remove_children)` flags from the most recent [`HostEvent::DeviceLeft`].
    pub const fn last_device_left_flags(&self) -> (bool, bool) {
        self.last_device_left_flags
    }

    /// Return `true` if the most recent NWK `Route Record` (`0x05`) was validated and accepted.
    pub const fn last_route_record_accepted(&self) -> bool {
        self.last_route_record_accepted
    }

    /// Drain `(dst_addr, aps_counter)` pairs for indirect TX entries that expired after
    /// `MAC_TRANSACTION_PERSISTENCE_TIME_US` without a child poll (`ZnpStatus::MacTransactionExpired`).
    pub fn drain_expired_indirect_tx_confirms(&mut self) -> Vec<(u16, u8)> {
        core::mem::take(&mut self.expired_indirect_tx_confirms)
    }

    pub(in crate::host) fn record_expired_indirect_tx_confirm(
        &mut self,
        dst_addr: u16,
        aps_counter: u8,
    ) {
        if self.expired_indirect_tx_confirms.len() >= MAX_APS_TX_FAILURES {
            self.expired_indirect_tx_confirms.remove(0);
        }
        self.expired_indirect_tx_confirms
            .push((dst_addr, aps_counter));
    }

    /// Advance the host state machine to `now_us` and return all Spinel `IID 1` frames
    /// ready to transmit to the RCP / bridge.
    pub fn tick(&mut self, now_us: u64) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        self.tick_with(now_us, |frame| frames.push(frame.to_vec()));
        frames
    }

    /// Ingest an incoming IEEE 802.15.4 MAC PSDU (with optional radio `rx_lqi`) in a single
    /// NWK/APS decryption pass, returning both the [`HostEvent`] and (for ZCL data frames)
    /// [`RxApsMeta`] so callers like `zigbee-ncp` never need to re-decrypt.
    pub fn handle_mac_psdu_rx_with_meta(
        &mut self,
        psdu: &[u8],
        rx_lqi: Option<u8>,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        self.handle_mac_psdu_rx_inner(psdu, rx_lqi, now_us, true, false, true)
    }

    /// Zero-alloc ZCL raw RX path for transparent NCP callers: runs zero-allocation OnOff
    /// state scanners (`scan_zcl_report_on_off` / `scan_zcl_read_attr_rsp_on_off`) to keep
    /// `StormShaper` in sync without allocating `Vec<AttributeReport>` /
    /// `Vec<ReadAttributeStatusRecord>`, and returns raw ZCL bytes once in `HostEvent::ZclFrame`
    /// without double-allocating `RxApsMeta::raw_zcl`.
    pub fn handle_mac_psdu_rx_raw(
        &mut self,
        psdu: &[u8],
        rx_lqi: Option<u8>,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        self.handle_mac_psdu_rx_inner(psdu, rx_lqi, now_us, true, true, true)
    }

    /// Zero-allocation variant of [`Self::handle_mac_psdu_rx_raw`]: for `HostEvent::ZclFrame`
    /// with payload `<= MAX_PSDU_LEN`, copies the raw ZCL/ZDO payload into the host's internal
    /// scratch buffer (`last_rx_zcl_payload()`) and returns `payload: Vec::new()` so transparent
    /// NCP callers incur zero heap allocations on steady-state RX frames.
    pub fn handle_mac_psdu_rx_raw_zero_alloc(
        &mut self,
        psdu: &[u8],
        rx_lqi: Option<u8>,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        self.rx_zcl_scratch_len = 0;
        self.use_rx_zcl_scratch = true;
        let res = self.handle_mac_psdu_rx_inner(psdu, rx_lqi, now_us, true, true, true);
        self.use_rx_zcl_scratch = false;
        res
    }

    /// Hardware-CRC-verified variant of [`Self::handle_mac_psdu_rx_raw_zero_alloc`].
    ///
    /// Skips software IEEE 802.15.4 CRC-16 verification on the trailing 2-byte FCS slot
    /// because the underlying radio/RCP (e.g. Silicon Labs RAIL or OpenThread Spinel
    /// `StreamRaw` with `SPINEL_MD_FLAG_BAD_FCS == 0`) already validated CRC-16 in hardware
    /// and may leave placeholder (`0x0000`) or stale bytes in the trailing 2-byte FCS slot.
    pub fn handle_mac_psdu_rx_raw_zero_alloc_hw_crc(
        &mut self,
        psdu: &[u8],
        rx_lqi: Option<u8>,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        self.rx_zcl_scratch_len = 0;
        self.use_rx_zcl_scratch = true;
        let res = self.handle_mac_psdu_rx_inner(psdu, rx_lqi, now_us, true, true, false);
        self.use_rx_zcl_scratch = false;
        res
    }

    /// Borrow the raw ZCL/ZDO payload populated by the most recent
    /// [`Self::handle_mac_psdu_rx_raw_zero_alloc`] call returning `HostEvent::ZclFrame`.
    #[inline]
    pub fn last_rx_zcl_payload(&self) -> &[u8] {
        &self.rx_zcl_scratch[..self.rx_zcl_scratch_len]
    }

    fn handle_mac_psdu_rx_inner(
        &mut self,
        psdu: &[u8],
        rx_lqi: Option<u8>,
        now_us: u64,
        capture_meta: bool,
        raw_zcl_only: bool,
        verify_fcs: bool,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        if self.boot_time_us.is_none() {
            self.boot_time_us = Some(now_us);
        }
        self.last_tick_us = self.last_tick_us.max(now_us);
        let (incoming_cost, lqi) = match rx_lqi {
            Some(l) => (lqi_to_link_cost(l), l),
            None => (1, 255),
        };
        let mac = if verify_fcs {
            parse_frame(psdu)?
        } else {
            parse_frame_without_fcs_check(psdu)?
        };
        match mac.prefix.fcf.frame_type {
            FrameType::MacCommand => {
                self.handle_mac_command_rx(&mac, rx_lqi, incoming_cost, lqi, now_us)
            }
            FrameType::Data => {
                // Inter-PAN / Touchlink (13-0402 §8.7-8.8) and Zigbee Green Power (14-0563) frames
                // carry unencrypted stub NWK headers and may arrive on broadcast PAN 0xFFFF or
                // the coordinator's own PAN. Handle them before normal NWK echo/decrypt paths.
                if mac.prefix.dst_pan_id == Some(MAC_BROADCAST_ADDR)
                    || mac.prefix.dst_pan_id == Some(self.config.pan_id)
                    || mac.prefix.dst_addr
                        == ieee802154_core::frame::Addr::Extended(self.config.ext_addr)
                {
                    if is_interpan_nwk_fcf(mac.payload) {
                        #[cfg(feature = "touchlink")]
                        return self.handle_interpan_rx(&mac);
                        #[cfg(not(feature = "touchlink"))]
                        return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                    }
                    if (mac.prefix.dst_pan_id == Some(MAC_BROADCAST_ADDR)
                        || mac.prefix.dst_pan_id == Some(self.config.pan_id))
                        && is_green_power_nwk_fcf(mac.payload)
                    {
                        #[cfg(feature = "green-power")]
                        return self.handle_green_power_rx(&mac, now_us);
                        #[cfg(not(feature = "green-power"))]
                        return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                    }
                }
                self.handle_nwk_data_frame_rx(
                    &mac,
                    rx_lqi,
                    incoming_cost,
                    lqi,
                    now_us,
                    capture_meta,
                    raw_zcl_only,
                )
            }
            other => Ok((HostEvent::IgnoredMacFrame(other), None)),
        }
    }

    #[inline(never)]
    pub fn purge_device_state(&mut self, short_addr: u16, device_ieee: u64) {
        self.clear_indirect_tx_and_aliases(device_ieee);
        self.pending_rejoin_sleepy.remove(&device_ieee);
        self.pending_tc_rejoin_fc_reset.remove(&device_ieee);
        self.pending_join_timeouts.remove(&device_ieee);
        self.clear_pending_tunnel_retry(device_ieee);
        self.clear_pending_direct_followup(device_ieee);
        self.clear_aged_out_child(device_ieee);
        self.aged_out_leave_last_us.remove(&device_ieee);
        #[cfg(feature = "vendor-quirks")]
        {
            self.battery_swap_fc_streak.remove(&device_ieee);
            self.battery_swap_leave_last_us.remove(&device_ieee);
            self.ed_last_valid_nwk_rx_us.remove(&device_ieee);
        }
        let removed_rec = self.devices.remove(&device_ieee);
        if removed_rec.is_some() {
            self.addr_table_dirty = true;
            self.invalidate_export_order();
        }
        let mapped_short = removed_rec.and_then(|rec| rec.short_opt());
        if let Some(s) = mapped_short {
            self.addr_table_dirty = true;
            self.short_to_ieee.remove(&s);
            self.source_routes.invalidate_addr(s);
            self.no_ack_streak.remove(&s);
            #[cfg(feature = "vendor-quirks")]
            self.route_status_failover_last_us.remove(&s);
            self.neighbors.remove(s);
            self.neighbor_link_costs.remove(&s);
            self.passively_seeded_neighbors.remove(&s);
            self.end_device_timeouts.remove(&s);
            self.sleepy_neighbors.remove(&s);
            self.aps_dup_table.remove_src(s);
            self.clear_aps_frag_slots_for(s, Some(device_ieee));
            self.shaper.purge_device(s);
            self.pending_tclk_cmd_retries.retain(|r| r.src_short != s);
            self.pending_aps_enc_acks.retain(|r| r.dst_short != s);
            self.last_confirm_keys.retain(|&(short, _, _)| short != s);
        }
        if short_addr < 0xFFF8
            && mapped_short != Some(short_addr)
            && self
                .short_to_ieee
                .get(&short_addr)
                .is_none_or(|&i| i == device_ieee)
        {
            if self.short_to_ieee.remove(&short_addr).is_some() {
                self.addr_table_dirty = true;
            }
            self.source_routes.invalidate_addr(short_addr);
            self.no_ack_streak.remove(&short_addr);
            #[cfg(feature = "vendor-quirks")]
            self.route_status_failover_last_us.remove(&short_addr);
            self.neighbors.remove(short_addr);
            self.neighbor_link_costs.remove(&short_addr);
            self.passively_seeded_neighbors.remove(&short_addr);
            self.end_device_timeouts.remove(&short_addr);
            self.sleepy_neighbors.remove(&short_addr);
            self.aps_dup_table.remove_src(short_addr);
            self.clear_aps_frag_slots_for(short_addr, Some(device_ieee));
            self.shaper.purge_device(short_addr);
            self.pending_tclk_cmd_retries
                .retain(|r| r.src_short != short_addr);
            self.pending_aps_enc_acks
                .retain(|r| r.dst_short != short_addr);
            self.last_confirm_keys
                .retain(|&(short, _, _)| short != short_addr);
        } else if mapped_short != Some(short_addr) {
            self.clear_aps_frag_slots_for(SHORT_ADDR_UNKNOWN, Some(device_ieee));
        }
        self.prev_nwk_incoming_fc.remove(&device_ieee);
        self.pending_tclk_keys.remove(&device_ieee);
        self.invalidate_tclk_cipher_cache(device_ieee);
        if self.remove_end_device_child(device_ieee) {
            self.addr_table_dirty = true;
        }
    }

    fn alloc_router_short_addr(&mut self) -> Option<u16> {
        const MAX_ROUTER_ADDRS: usize = (0xFFF0 - 0x1000) + 1;
        for _ in 0..MAX_ROUTER_ADDRS {
            let candidate = self.next_router_short;
            self.next_router_short = if self.next_router_short >= 0xFFF0 {
                0x1000
            } else {
                self.next_router_short.wrapping_add(1)
            };
            if candidate != COORDINATOR_SHORT_ADDR
                && candidate < 0xFFF8
                && !self.short_to_ieee.contains_key(&candidate)
                && !self.rejoin_poll_aliases.contains_key(&candidate)
            {
                return Some(candidate);
            }
        }
        None
    }

    fn alloc_mac_seq(&mut self) -> u8 {
        let s = self.mac_seq;
        self.mac_seq = self.mac_seq.wrapping_add(1);
        s
    }

    fn alloc_nwk_seq(&mut self) -> u8 {
        let s = self.nwk_seq;
        self.nwk_seq = self.nwk_seq.wrapping_add(1);
        s
    }

    fn alloc_nwk_frame_counter(&mut self) -> Result<u32, NwkError> {
        let fc = self.nwk_frame_counter;
        self.nwk_frame_counter = self
            .nwk_frame_counter
            .checked_add(1)
            .ok_or(NwkError::FrameCounterExhausted)?;
        Ok(fc)
    }

    fn alloc_aps_frame_counter(&mut self) -> Result<u32, NwkError> {
        let fc = self.aps_frame_counter;
        self.aps_frame_counter = self
            .aps_frame_counter
            .checked_add(1)
            .ok_or(NwkError::FrameCounterExhausted)?;
        Ok(fc)
    }
}

#[cfg(all(test, feature = "radio-spinel"))]
mod auto_bootstrap_tests {
    use super::*;
    use crate::nwk::{
        build_end_device_timeout_req_cmd, encrypt_nwk_frame, EndDeviceTimeoutReqCmd,
        NwkAuxSecHeader, NwkDiscoverRoute, NwkFrameControl, NwkFrameType, NwkHeader,
    };
    use ieee802154_core::frame::{
        build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameVersion,
    };
    use ieee802154_core::spinel::{encode_spinel_frame, SpinelFrame, SpinelHeader};

    const PAN_ID: u16 = 0x1A62;
    const COORD_IEEE: u64 = 0x0012_4B00_0000_0001;
    const NWK_KEY: [u8; 16] = [
        0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C,
        0x0D,
    ];
    const CHANNEL: u8 = 15;

    fn wrap_stream_raw(psdu: &[u8]) -> Vec<u8> {
        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: psdu,
        };
        let mut out = alloc::vec![0u8; psdu.len() + 16];
        let len = encode_spinel_frame(&sp, &mut out).unwrap();
        out.truncate(len);
        out
    }

    fn build_beacon_request_spinel(seq: u8) -> Vec<u8> {
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let len = build_frame(
            &FrameBuilder {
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
                seq_num: Some(seq),
                dst_pan_id: Some(MAC_BROADCAST_ADDR),
                dst_addr: Addr::Short(MAC_BROADCAST_ADDR),
                src_pan_id: None,
                src_addr: Addr::None,
                aux_security: None,
                header_ies: &[],
                payload: &[MAC_CMD_BEACON_REQUEST],
            },
            &mut psdu,
        )
        .unwrap();
        wrap_stream_raw(&psdu[..len])
    }

    fn build_mac_assoc_request_spinel(device_ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let len = build_frame(
            &FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::MacCommand,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: false,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2003,
                    src_addr_mode: AddrMode::Extended,
                },
                seq_num: Some(seq),
                dst_pan_id: Some(PAN_ID),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: Some(MAC_BROADCAST_ADDR),
                src_addr: Addr::Extended(device_ieee),
                aux_security: None,
                header_ies: &[],
                payload: &[MAC_CMD_ASSOCIATION_REQUEST, capability],
            },
            &mut psdu,
        )
        .unwrap();
        wrap_stream_raw(&psdu[..len])
    }

    fn build_secured_ed_timeout_req_spinel(
        src_short: u16,
        src_ieee: u64,
        nwk_fc: u32,
        seq: u8,
        requested_timeout: u8,
    ) -> Vec<u8> {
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
                end_device_initiator: true,
            },
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: src_short,
            radius: 1,
            seq_num: seq,
            dst_ieee: None,
            src_ieee: Some(src_ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        let payload = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
            requested_timeout,
            end_device_config: 0,
        });
        let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
        let secured_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &payload, &NWK_KEY)
            .expect("seal NWK End Device Timeout Req");
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let len = build_frame(
            &FrameBuilder {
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
                seq_num: Some(seq),
                dst_pan_id: Some(PAN_ID),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: None,
                src_addr: Addr::Short(src_short),
                aux_security: None,
                header_ies: &[],
                payload: &secured_nwk,
            },
            &mut psdu,
        )
        .unwrap();
        wrap_stream_raw(&psdu[..len])
    }

    #[test]
    fn auto_bootstrap_accepts_up_to_4_seds_then_caps_at_4() {
        let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
        assert_eq!(cfg.max_end_device_children, 0);
        assert_eq!(cfg.auto_bootstrap_end_device_children, 0);
        cfg.auto_bootstrap_end_device_children = 4;

        let mut host = ZigbeeHost::new(cfg);
        let mut now_us = 1_000_000u64;
        host.permit_join(180, now_us);

        // Fresh routerless network: effective_max == 4 and beacon advertises end_device_capacity = true.
        assert_eq!(host.effective_max_end_device_children(), 4);
        match host
            .handle_spinel_rx(&build_beacon_request_spinel(1), now_us)
            .unwrap()
        {
            HostEvent::BeaconRequestReplied { beacon } => {
                assert!(
                    beacon.end_device_capacity,
                    "fresh routerless network must advertise end_device_capacity = true"
                );
            }
            other => panic!("expected BeaconRequestReplied, got {other:?}"),
        }

        // Accept up to 4 SEDs via MAC Association Request (is_ffd=false, cap=0x80).
        for i in 0..4u64 {
            now_us += 200_000;
            let sed_ieee = 0x0015_8D00_AAAA_0001 + i;
            match host
                .handle_spinel_rx(
                    &build_mac_assoc_request_spinel(sed_ieee, 0x80, 10 + i as u8),
                    now_us,
                )
                .unwrap()
            {
                HostEvent::AssociationResponded {
                    device_ieee,
                    status,
                    ..
                } => {
                    assert_eq!(device_ieee, sed_ieee);
                    assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);
                }
                other => panic!("expected AssociationResponded for SED {i}, got {other:?}"),
            }
        }
        assert_eq!(host.end_device_children.len(), 4);
        assert_eq!(host.effective_max_end_device_children(), 4);

        // Beacon now flips end_device_capacity = false because 4/4 bootstrap slots are full.
        now_us += 200_000;
        match host
            .handle_spinel_rx(&build_beacon_request_spinel(20), now_us)
            .unwrap()
        {
            HostEvent::BeaconRequestReplied { beacon } => {
                assert!(
                    !beacon.end_device_capacity,
                    "beacon must report end_device_capacity = false when 4/4 bootstrap slots are full"
                );
            }
            other => panic!("expected BeaconRequestReplied, got {other:?}"),
        }

        // 5th SED is rejected with PAN_AT_CAPACITY.
        now_us += 200_000;
        let sed5_ieee = 0x0015_8D00_AAAA_0005;
        match host
            .handle_spinel_rx(&build_mac_assoc_request_spinel(sed5_ieee, 0x80, 21), now_us)
            .unwrap()
        {
            HostEvent::AssociationResponded { status, .. } => {
                assert_eq!(status, MAC_ASSOC_STATUS_PAN_AT_CAPACITY);
            }
            other => panic!("expected PAN_AT_CAPACITY for 5th SED, got {other:?}"),
        }
    }

    #[test]
    fn auto_bootstrap_router_join_flips_beacon_off_and_existing_sed_keepalive_succeeds() {
        let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
        cfg.auto_bootstrap_end_device_children = 4;

        let mut host = ZigbeeHost::new(cfg);
        let mut now_us = 1_000_000u64;
        host.permit_join(180, now_us);

        // 1. Join 1 bootstrap SED while routerless.
        let sed0_ieee = 0x0015_8D00_AAAA_0001;
        let sed0_short = match host
            .handle_spinel_rx(&build_mac_assoc_request_spinel(sed0_ieee, 0x80, 10), now_us)
            .unwrap()
        {
            HostEvent::AssociationResponded {
                assigned_short,
                status,
                ..
            } => {
                assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);
                assigned_short
            }
            other => panic!("expected bootstrap SED join SUCCESS, got {other:?}"),
        };
        assert_eq!(host.end_device_children.len(), 1);
        assert_eq!(host.effective_max_end_device_children(), 4);

        // 2. Router #1 joins (is_ffd=true, cap=0x8E): effective_max drops 4 -> 0 and beacon flips false.
        now_us += 200_000;
        let router_ieee = 0x0015_8D00_BBBB_0001;
        match host
            .handle_spinel_rx(
                &build_mac_assoc_request_spinel(router_ieee, 0x8E, 30),
                now_us,
            )
            .unwrap()
        {
            HostEvent::AssociationResponded { status, .. } => {
                assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);
            }
            other => panic!("expected router join SUCCESS, got {other:?}"),
        }
        assert_eq!(
            host.effective_max_end_device_children(),
            0,
            "effective_max must drop to 0 once router #1 joins"
        );

        now_us += 200_000;
        match host
            .handle_spinel_rx(&build_beacon_request_spinel(31), now_us)
            .unwrap()
        {
            HostEvent::BeaconRequestReplied { beacon } => {
                assert!(
                    !beacon.end_device_capacity,
                    "beacon must flip end_device_capacity = false after router #1 joins"
                );
            }
            other => panic!("expected BeaconRequestReplied, got {other:?}"),
        }

        // New SED is now rejected with PAN_AT_CAPACITY even though only 1 child is attached.
        now_us += 200_000;
        let sed_after_router = 0x0015_8D00_AAAA_0099;
        match host
            .handle_spinel_rx(
                &build_mac_assoc_request_spinel(sed_after_router, 0x80, 32),
                now_us,
            )
            .unwrap()
        {
            HostEvent::AssociationResponded { status, .. } => {
                assert_eq!(status, MAC_ASSOC_STATUS_PAN_AT_CAPACITY);
            }
            other => panic!("expected PAN_AT_CAPACITY after router join, got {other:?}"),
        }

        // 3. Existing bootstrap SED #0 keepalive (End Device Timeout Request 0x0B) still succeeds!
        now_us += 200_000;
        let ed_timeout_rx = build_secured_ed_timeout_req_spinel(sed0_short, sed0_ieee, 1, 40, 8);
        host.handle_spinel_rx(&ed_timeout_rx, now_us).unwrap();
        assert!(
            host.end_device_children.contains(&sed0_ieee),
            "existing bootstrap SED must remain in end_device_children"
        );
        assert_eq!(
            host.end_device_timeouts.get(&sed0_short).copied(),
            Some(8),
            "existing bootstrap SED keepalive must refresh end_device_timeouts even when effective_max == 0"
        );
        assert!(
            host.indirect_tx_queue
                .get(&sed0_ieee)
                .is_some_and(|q| !q.is_empty()),
            "coordinator must enqueue End Device Timeout Response for existing bootstrap SED"
        );
    }

    #[test]
    fn auto_bootstrap_reboot_guard_with_restored_router_does_not_enter_bootstrap() {
        let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
        cfg.auto_bootstrap_end_device_children = 4;
        let mut host = ZigbeeHost::new(cfg);

        // Simulate post-reboot state where a known router was restored from NVS into `devices`,
        // even though `neighbors` is empty (router has not sent Link Status yet).
        let restored_router_short = 0x1001;
        let restored_router_ieee = 0x0015_8D00_CCCC_0001;
        host.import_backup_device(
            restored_router_short,
            restored_router_ieee,
            Some([0x33; 16]),
        );
        assert!(host.neighbors.iter().next().is_none());
        assert_eq!(
            host.effective_max_end_device_children(),
            0,
            "restored router in devices must prevent false bootstrap mode after reboot"
        );

        let now_us = 2_000_000;
        host.permit_join(180, now_us);

        // Beacon must advertise end_device_capacity = false.
        match host
            .handle_spinel_rx(&build_beacon_request_spinel(1), now_us)
            .unwrap()
        {
            HostEvent::BeaconRequestReplied { beacon } => {
                assert!(!beacon.end_device_capacity);
            }
            other => panic!("expected BeaconRequestReplied, got {other:?}"),
        }

        // New SED association must be rejected with PAN_AT_CAPACITY.
        let new_sed_ieee = 0x0015_8D00_DDDD_0001;
        match host
            .handle_spinel_rx(
                &build_mac_assoc_request_spinel(new_sed_ieee, 0x80, 2),
                now_us + 100_000,
            )
            .unwrap()
        {
            HostEvent::AssociationResponded { status, .. } => {
                assert_eq!(status, MAC_ASSOC_STATUS_PAN_AT_CAPACITY);
            }
            other => panic!("expected PAN_AT_CAPACITY on rebooted router network, got {other:?}"),
        }
    }

    #[test]
    fn aps_enc_ack_mismatched_cluster_or_endpoints_does_not_complete_and_reaches_shaper() {
        let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
        let mut host = ZigbeeHost::new(cfg);
        let dst_short = 0x5555u16;
        let dst_ieee = 0x0015_8D00_5555_0001u64;
        host.import_backup_device(dst_short, dst_ieee, Some([0xCC; 16]));

        // Enqueue a normal StormShaper unicast with ACK requested to (dst_short, dst_ep=3, src_ep=1, cluster=0x0008).
        let shaper_cnt = host
            .enqueue_unicast_with_options(
                dst_short,
                3,
                1,
                0x0008,
                0x0104,
                true,
                30,
                &[0x01u8, 0x01, 0x00][..],
            )
            .unwrap();
        let _ = host.tick(1_000);

        // Record a pending APS-encrypted unicast to the SAME dst_short & SAME aps_counter,
        // but different (cluster_id=0x0006, src_ep=1, dst_ep=2).
        host.record_pending_aps_enc_ack(
            dst_short,
            shaper_cnt,
            0x0006,
            1,
            2,
            false,
            30,
            alloc::vec![0xAA, 0xBB],
            1_000,
        );
        assert_eq!(host.pending_aps_enc_ack_count(), 1);

        // Build an incoming APS Data ACK from dst_short matching StormShaper (cluster=0x0008, src_ep=3, dst_ep=1),
        // which mismatches PendingApsEncAck.
        let ack_aps = crate::aps_zcl::ApsHeader {
            frame_type: crate::aps_zcl::ApsFrameType::Ack,
            delivery_mode: crate::aps_zcl::ApsDeliveryMode::Unicast,
            ack_format: false,
            security: false,
            ack_request: false,
            extended_header: false,
            dst_endpoint: Some(1),
            group_id: None,
            cluster_id: Some(0x0008),
            profile_id: Some(0x0104),
            src_endpoint: Some(3),
            aps_counter: shaper_cnt,
            ext_hdr: None,
        };
        let mut aps_buf = [0u8; 32];
        let aps_len = ack_aps.try_encode_into(&mut aps_buf).unwrap();
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl {
                frame_type: NwkFrameType::Data,
                protocol_version: 2,
                discover_route: NwkDiscoverRoute::Suppress,
                multicast: false,
                security: true,
                source_route: false,
                dst_ieee: false,
                src_ieee: false,
                end_device_initiator: false,
            },
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: dst_short,
            radius: 10,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(1, dst_ieee, 0);
        let secured_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &aps_buf[..aps_len], &NWK_KEY).unwrap();
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(
            &FrameBuilder {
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
                seq_num: Some(1),
                dst_pan_id: Some(PAN_ID),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: None,
                src_addr: Addr::Short(dst_short),
                aux_security: None,
                header_ies: &[],
                payload: &secured_nwk,
            },
            &mut psdu,
        )
        .unwrap();
        let spinel = wrap_stream_raw(&psdu[..psdu_len]);

        match host.handle_spinel_rx(&spinel, 2_000).unwrap() {
            HostEvent::ApsAck {
                src_addr,
                aps_counter,
                matched_in_flight,
            } => {
                assert_eq!(src_addr, dst_short);
                assert_eq!(aps_counter, shaper_cnt);
                assert!(
                    matched_in_flight,
                    "mismatched APS Data ACK must fall through to StormShaper"
                );
            }
            other => panic!("expected HostEvent::ApsAck, got {other:?}"),
        }
        assert_eq!(
            host.pending_aps_enc_ack_count(),
            1,
            "mismatched (cluster_id, src_ep, dst_ep) ACK must NOT complete PendingApsEncAck"
        );

        // Verify strict matcher rejects each mismatched field and accepts exact match.
        assert!(!host.on_aps_enc_ack_matched(dst_short, shaper_cnt, 0x0008, 2, 1));
        assert!(!host.on_aps_enc_ack_matched(dst_short, shaper_cnt, 0x0006, 3, 1));
        assert!(!host.on_aps_enc_ack_matched(dst_short, shaper_cnt, 0x0006, 2, 4));
        assert!(host.on_aps_enc_ack_matched(dst_short, shaper_cnt, 0x0006, 2, 1));
        assert_eq!(host.pending_aps_enc_ack_count(), 0);
    }

    #[test]
    fn record_pending_aps_enc_ack_overflow_eviction_records_failure_and_purges_indirect_tx() {
        let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
        let mut host = ZigbeeHost::new(cfg);
        let dst_short = 0x6000u16;
        let dst_ieee = 0x0015_8D00_6000_0001u64;
        host.import_backup_device(dst_short, dst_ieee, Some([0xDD; 16]));

        assert!(host.enqueue_indirect_tx_inner(dst_ieee, alloc::vec![0x11; 10], 1_000, Some(10)));
        assert!(host.enqueue_indirect_tx_inner(dst_ieee, alloc::vec![0x22; 10], 1_000, Some(99)));
        assert_eq!(host.indirect_tx_len(dst_ieee), 2);

        // Insert initial entry (dst_short=0x6000, aps_counter=10) at index 0.
        host.record_pending_aps_enc_ack(
            dst_short,
            10,
            0x0006,
            1,
            1,
            false,
            30,
            alloc::vec![0x01],
            1_000,
        );
        // Fill remaining slots + 1 more to evict index 0.
        for i in 0..MAX_PENDING_APS_ENC_ACKS {
            host.record_pending_aps_enc_ack(
                0x6100 + i as u16,
                20 + i as u8,
                0x0006,
                1,
                1,
                false,
                30,
                alloc::vec![0x02],
                2_000 + i as u64,
            );
        }

        assert_eq!(host.pending_aps_enc_ack_count(), MAX_PENDING_APS_ENC_ACKS);
        assert_eq!(
            host.drain_aps_tx_failures(),
            alloc::vec![(dst_short, 10)],
            "overflow eviction must record APS TX failure for evicted entry"
        );
        assert_eq!(
            host.indirect_tx_len(dst_ieee),
            1,
            "overflow eviction must purge matching indirect TX entry while retaining unrelated ones"
        );
        assert!(
            !host.has_unexpired_indirect_aps_counter(dst_ieee, 10, 3_000),
            "evicted aps_counter must be purged from indirect_tx_queue"
        );
        assert!(
            host.has_unexpired_indirect_aps_counter(dst_ieee, 99, 3_000),
            "unrelated indirect TX entry must remain queued"
        );
    }

    #[test]
    fn link_status_chunk_chaining_clears_staged_chunks_on_backpressure_and_tx_error() {
        let make_router = |i: u16| crate::nwk::NeighborEntry {
            short_addr: 0x1000 + i,
            ext_addr: Some(0x0015_8D00_1000_0000 + u64::from(i)),
            device_type: crate::nwk::DeviceType::Router,
            incoming_cost: 1,
            outgoing_cost: 1,
            age: 0,
            lqi: 200,
            last_seen_us: 1_000,
        };

        // Part A: `build_broadcast_spinel_into` Err(_) on Link Status clears remaining staged chunks.
        let mut cfg_err = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
        cfg_err.shaper.max_broadcast_queue = 1;
        let mut host_err = ZigbeeHost::new(cfg_err);
        for i in 0..45u16 {
            host_err.neighbors.upsert(make_router(i));
        }
        assert!(host_err.enqueue_link_status());
        assert_eq!(host_err.pending_link_status_chunks.len(), 2);
        host_err.nwk_frame_counter = u32::MAX;
        let _ = host_err.tick(1_000_000);
        assert!(
            host_err.pending_link_status_chunks.is_empty(),
            "build_broadcast_spinel_into Err(_) on Link Status must clear remaining staged chunks"
        );

        // Part B: Broadcast-queue backpressure when chaining chunk 1 clears remaining staged chunks.
        let mut cfg_bp = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
        cfg_bp.shaper.max_broadcast_queue = 1;
        let mut host_bp = ZigbeeHost::new(cfg_bp);
        for i in 0..45u16 {
            host_bp.neighbors.upsert(make_router(i));
        }
        let target = 0x3333u16;
        host_bp.import_backup_device(target, 0x0015_8D00_3333_0001, None);
        let _ = host_bp
            .enqueue_unicast_with_options(
                target,
                1,
                1,
                0x0006,
                0x0104,
                true,
                30,
                &[0x01u8, 0x01, 0x01][..],
            )
            .unwrap();
        let _ = host_bp.tick(10_000);
        // Enqueue Link Status right before retry #1 triggers RouteFailover -> MTORR,
        // which occupies the sole broadcast_queue slot (cap=1) before chunk0 chains chunk1.
        assert!(host_bp.enqueue_link_status());
        assert_eq!(host_bp.pending_link_status_chunks.len(), 2);
        let _ = host_bp.tick(10_000 + 800_000);
        assert!(
            host_bp.pending_link_status_chunks.is_empty(),
            "broadcast-queue backpressure on Link Status chunk chaining must clear remaining staged chunks"
        );
        assert!(
            host_bp.shaper.stats().broadcasts_throttled >= 1,
            "expected chunk1 enqueue to hit broadcast_queue backpressure"
        );
    }

    #[test]
    fn r2_purge_device_state_pending_aps_enc_acks_ownership_and_mapped_short() {
        const PAN_ID: u16 = 0x1A62;
        const COORD_IEEE: u64 = 0x0012_4B00_CAFE_BABE;
        const NWK_KEY: [u8; 16] = [0x42; 16];
        const CHANNEL: u8 = 15;

        let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL));
        let stale_ieee = 0x0015_8D00_AAAA_0001u64;
        let stale_mapped_short = 0x2201u16;
        let other_ieee = 0x0015_8D00_BBBB_0002u64;
        let reassigned_short = 0x2202u16;

        host.import_backup_device(stale_mapped_short, stale_ieee, None);
        host.import_backup_device(reassigned_short, other_ieee, Some([0xBB; 16]));

        // Pending APS-encrypted ACKs for both `other_ieee` (at `reassigned_short`) and
        // `stale_ieee` (at `stale_mapped_short`).
        host.record_pending_aps_enc_ack(
            reassigned_short,
            10,
            0x0006,
            1,
            1,
            false,
            30,
            alloc::vec![0xAA],
            1_000,
        );
        host.record_pending_aps_enc_ack(
            stale_mapped_short,
            11,
            0x0006,
            1,
            1,
            false,
            30,
            alloc::vec![0xBB],
            1_000,
        );
        assert_eq!(host.pending_aps_enc_ack_count(), 2);

        // (a) Calling `purge_device_state(reassigned_short, stale_ieee)` must NOT drop
        // `other_ieee`'s pending APS-encrypted ACK at `reassigned_short`, while still
        // purging `stale_ieee`'s own `mapped_short` entry.
        host.purge_device_state(reassigned_short, stale_ieee);
        assert_eq!(
            host.pending_aps_enc_ack_count(),
            1,
            "purge_device_state with reassigned short must preserve other_ieee's pending_aps_enc_acks"
        );
        assert_eq!(host.pending_aps_enc_acks[0].dst_short, reassigned_short);

        // (b) Calling `purge_device_state(0xFFFF, other_ieee)` must purge `other_ieee`'s
        // `pending_aps_enc_acks` via its `mapped_short`.
        host.purge_device_state(SHORT_ADDR_UNKNOWN, other_ieee);
        assert_eq!(
            host.pending_aps_enc_ack_count(),
            0,
            "purge_device_state(0xFFFF, ieee) must purge pending_aps_enc_acks for mapped_short"
        );
    }

    #[test]
    fn r2_verified_tclk_leave_update_device_and_disassoc_cleanup() {
        use crate::aps_zcl::{UpdateDeviceCommand, UpdateDeviceStatus};
        use crate::nwk::{build_leave_cmd, LeaveCmd, NwkAuxSecHeader, NwkFrameControl, NwkHeader};
        use ieee802154_core::frame::{
            build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType,
            FrameVersion,
        };

        const PAN_ID: u16 = 0x1A62;
        const COORD_IEEE: u64 = 0x0012_4B00_CAFE_BABE;
        const NWK_KEY: [u8; 16] = [0x42; 16];
        const CHANNEL: u8 = 15;

        let target_ieee = 0x0015_8D00_1111_0001u64;
        let target_short = 0x3101u16;
        let other_ieee = 0x0015_8D00_2222_0002u64;
        let other_short = 0x3102u16;

        let setup_host = |allow_disassoc: bool| {
            let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
            cfg.allow_unauthenticated_mac_disassoc = allow_disassoc;
            let mut host = ZigbeeHost::new(cfg);
            host.import_backup_device(target_short, target_ieee, Some([0x11; 16]));
            host.import_backup_device(other_short, other_ieee, Some([0x22; 16]));
            host.record_pending_aps_enc_ack(
                target_short,
                1,
                0x0006,
                1,
                1,
                false,
                30,
                alloc::vec![0xAA],
                1_000,
            );
            host.record_pending_aps_enc_ack(
                other_short,
                2,
                0x0006,
                1,
                1,
                false,
                30,
                alloc::vec![0xBB],
                1_000,
            );
            host.enqueue_pending_direct_followup(target_ieee, alloc::vec![0x01; 12], 1_000);
            host.enqueue_pending_direct_followup(other_ieee, alloc::vec![0x02; 12], 1_000);
            host
        };

        // (1) Verified-TCLK NWK Leave (`rejoin = false`, preserves verified TCLK).
        {
            let mut host = setup_host(false);
            let nwk_hdr = NwkHeader {
                frame_ctrl: NwkFrameControl::command_secured(),
                dst_addr: COORDINATOR_SHORT_ADDR,
                src_addr: target_short,
                radius: 1,
                seq_num: 1,
                dst_ieee: None,
                src_ieee: Some(target_ieee),
                multicast_ctrl: None,
                source_route: None,
            };
            let aux = NwkAuxSecHeader::network_key(1, target_ieee, 0);
            let leave_payload = build_leave_cmd(&LeaveCmd {
                rejoin: false,
                request: false,
                remove_children: false,
            });
            let secured_nwk =
                crate::nwk::encrypt_nwk_frame(&nwk_hdr, &aux, &leave_payload, &NWK_KEY).unwrap();
            let mut psdu = [0u8; MAX_PSDU_LEN];
            let psdu_len = build_frame(
                &FrameBuilder {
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
                    seq_num: Some(1),
                    dst_pan_id: Some(PAN_ID),
                    dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                    src_pan_id: None,
                    src_addr: Addr::Short(target_short),
                    aux_security: None,
                    header_ies: &[],
                    payload: &secured_nwk,
                },
                &mut psdu,
            )
            .unwrap();
            let spinel = wrap_stream_raw(&psdu[..psdu_len]);
            let ev = host.handle_spinel_rx(&spinel, 2_000).unwrap();
            assert!(matches!(
                ev,
                HostEvent::DeviceLeft {
                    short_addr,
                    ieee,
                    rejoin: false
                } if short_addr == target_short && ieee == target_ieee
            ));
            assert!(
                host.devices
                    .get(&target_ieee)
                    .is_some_and(|r| r.link_key.is_some()),
                "verified TCLK must be preserved on NWK Leave"
            );
            assert_eq!(host.pending_aps_enc_acks.len(), 1);
            assert_eq!(host.pending_aps_enc_acks[0].dst_short, other_short);
            assert_eq!(host.pending_direct_followups.len(), 1);
            assert_eq!(host.pending_direct_followups[0].device_ieee, other_ieee);
        }

        // (2) Verified-TCLK `Update-Device(DeviceLeft)`.
        {
            let mut host = setup_host(false);
            let ev = host
                .handle_update_device(
                    0x4001,
                    UpdateDeviceCommand {
                        device_ieee: target_ieee,
                        device_short: target_short,
                        status: UpdateDeviceStatus::DeviceLeft,
                    },
                    2_000,
                )
                .unwrap();
            assert!(matches!(
                ev,
                HostEvent::DeviceLeft {
                    short_addr,
                    ieee,
                    rejoin: false
                } if short_addr == target_short && ieee == target_ieee
            ));
            assert!(
                host.devices
                    .get(&target_ieee)
                    .is_some_and(|r| r.link_key.is_some()),
                "verified TCLK must be preserved on Update-Device(DeviceLeft)"
            );
            assert_eq!(host.pending_aps_enc_acks.len(), 1);
            assert_eq!(host.pending_aps_enc_acks[0].dst_short, other_short);
            assert_eq!(host.pending_direct_followups.len(), 1);
            assert_eq!(host.pending_direct_followups[0].device_ieee, other_ieee);
        }

        // (3) Verified-TCLK MAC Disassociation Notification.
        {
            let mut host = setup_host(true);
            let fcf = FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            };
            let mut psdu = [0u8; 64];
            let len = build_frame(
                &FrameBuilder {
                    fcf,
                    seq_num: Some(7),
                    dst_pan_id: Some(PAN_ID),
                    dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                    src_pan_id: None,
                    src_addr: Addr::Extended(target_ieee),
                    aux_security: None,
                    header_ies: &[],
                    payload: &[MAC_CMD_DISASSOCIATION_NOTIFICATION, 0x02],
                },
                &mut psdu,
            )
            .unwrap();
            let parsed = parse_frame(&psdu[..len]).unwrap();
            let (ev, _) = host
                .handle_mac_command_rx(&parsed, Some(200), 1, 200, 2_000)
                .unwrap();
            assert!(matches!(
                ev,
                HostEvent::Disassociated {
                    device_ieee,
                    short_addr: Some(s),
                    reason: 0x02
                } if device_ieee == target_ieee && s == target_short
            ));
            assert_eq!(host.pending_aps_enc_acks.len(), 1);
            assert_eq!(host.pending_aps_enc_acks[0].dst_short, other_short);
            assert_eq!(host.pending_direct_followups.len(), 1);
            assert_eq!(host.pending_direct_followups[0].device_ieee, other_ieee);
        }
    }

    #[test]
    fn r3_sleepy_poll_aps_enc_ack_no_premature_confirm_and_clean_ack() {
        use ieee802154_core::frame::{
            build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType,
            FrameVersion,
        };

        const PAN_ID: u16 = 0x1A62;
        const COORD_IEEE: u64 = 0x0012_4B00_CAFE_BABE;
        const NWK_KEY: [u8; 16] = [0x42; 16];
        const CHANNEL: u8 = 15;

        let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
        let mut host = ZigbeeHost::new(cfg);
        let child_short = 0x5101u16;
        let child_ieee = 0x0015_8D00_5101_0001u64;
        host.import_backup_device(child_short, child_ieee, Some([0xAA; 16]));
        host.sleepy_neighbors.insert(child_short);

        let aps_cnt = 42u8;
        assert!(host.enqueue_indirect_tx_inner(
            child_ieee,
            alloc::vec![0x61, 0x88, 0x01, 0x62, 0x1A, 0x01, 0x51, 0x00, 0x00, 0x00, 0x00],
            1_000,
            Some(aps_cnt),
        ));
        host.record_pending_aps_enc_ack(
            child_short,
            aps_cnt,
            0x0006,
            1,
            2,
            false,
            30,
            alloc::vec![0xDE, 0xAD],
            1_000,
        );
        assert!(host.has_pending_aps_enc_ack(child_short, aps_cnt));

        // Sleepy child polls with MAC Data Request -> pops the indirect TX.
        let mut poll_psdu = [0u8; 64];
        let poll_len = build_frame(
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
                seq_num: Some(1),
                dst_pan_id: Some(PAN_ID),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: None,
                src_addr: Addr::Short(child_short),
                aux_security: None,
                header_ies: &[],
                payload: &[MAC_CMD_DATA_REQUEST],
            },
            &mut poll_psdu,
        )
        .unwrap();
        let parsed = parse_frame(&poll_psdu[..poll_len]).unwrap();
        let _ = host
            .handle_mac_command_rx(&parsed, Some(200), 1, 200, 2_000)
            .unwrap();

        assert_eq!(host.indirect_tx_len(child_ieee), 0);
        assert!(
            host.shaper.take_canceled_tx_confirms().is_empty(),
            "popping an APS-encrypted ACK-requested indirect TX on poll must NOT emit premature CanceledTxConfirm"
        );
        assert!(host.has_pending_aps_enc_ack(child_short, aps_cnt));

        // Subsequent matching APS ACK completes it cleanly.
        assert!(host.on_aps_enc_ack_matched(child_short, aps_cnt, 0x0006, 2, 1));
        assert!(!host.has_pending_aps_enc_ack(child_short, aps_cnt));
        assert_eq!(host.pending_aps_enc_ack_count(), 0);
    }

    #[test]
    fn r3_indirect_tx_expiry_cancels_pending_aps_enc_ack() {
        use ieee802154_core::frame::{
            build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType,
            FrameVersion,
        };

        const PAN_ID: u16 = 0x1A62;
        const COORD_IEEE: u64 = 0x0012_4B00_CAFE_BABE;
        const NWK_KEY: [u8; 16] = [0x42; 16];
        const CHANNEL: u8 = 15;

        let child_short = 0x5201u16;
        let child_ieee = 0x0015_8D00_5201_0001u64;

        // (1) Active expiry via `expire_indirect_tx`.
        {
            let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
            let mut host = ZigbeeHost::new(cfg);
            host.import_backup_device(child_short, child_ieee, Some([0xBB; 16]));
            host.sleepy_neighbors.insert(child_short);

            let aps_cnt = 55u8;
            assert!(host.enqueue_indirect_tx_inner(
                child_ieee,
                alloc::vec![0x61, 0x88, 0x01, 0x62, 0x1A, 0x01, 0x52, 0x00, 0x00, 0x00, 0x00],
                1_000,
                Some(aps_cnt),
            ));
            host.record_pending_aps_enc_ack(
                child_short,
                aps_cnt,
                0x0006,
                1,
                1,
                false,
                30,
                alloc::vec![0xAB],
                1_000,
            );
            let expired_at = 1_000 + MAC_TRANSACTION_PERSISTENCE_TIME_US + 1;
            let _ = host.expire_indirect_tx(expired_at);

            assert_eq!(
                host.pending_aps_enc_ack_count(),
                0,
                "expire_indirect_tx must cancel pending_aps_enc_acks for expired indirect TX"
            );
            assert_eq!(
                host.drain_expired_indirect_tx_confirms(),
                alloc::vec![(child_short, aps_cnt)]
            );
            // Advancing timers far into the future must not emit phantom retries or duplicate failures.
            let _ = host.tick(expired_at + 60_000_000);
            assert!(host.shaper.take_canceled_tx_confirms().is_empty());
            assert!(host.drain_expired_indirect_tx_confirms().is_empty());
        }

        // (2) Lazy expiry on sleepy child MAC Data Request poll.
        {
            let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
            let mut host = ZigbeeHost::new(cfg);
            host.import_backup_device(child_short, child_ieee, Some([0xBB; 16]));
            host.sleepy_neighbors.insert(child_short);

            let aps_cnt = 56u8;
            assert!(host.enqueue_indirect_tx_inner(
                child_ieee,
                alloc::vec![0x61, 0x88, 0x01, 0x62, 0x1A, 0x01, 0x52, 0x00, 0x00, 0x00, 0x00],
                1_000,
                Some(aps_cnt),
            ));
            host.record_pending_aps_enc_ack(
                child_short,
                aps_cnt,
                0x0006,
                1,
                1,
                false,
                30,
                alloc::vec![0xAC],
                1_000,
            );

            let mut poll_psdu = [0u8; 64];
            let poll_len = build_frame(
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
                    seq_num: Some(2),
                    dst_pan_id: Some(PAN_ID),
                    dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                    src_pan_id: None,
                    src_addr: Addr::Short(child_short),
                    aux_security: None,
                    header_ies: &[],
                    payload: &[MAC_CMD_DATA_REQUEST],
                },
                &mut poll_psdu,
            )
            .unwrap();
            let parsed = parse_frame(&poll_psdu[..poll_len]).unwrap();
            let expired_at = 1_000 + MAC_TRANSACTION_PERSISTENCE_TIME_US + 1;
            let _ = host
                .handle_mac_command_rx(&parsed, Some(200), 1, 200, expired_at)
                .unwrap();

            assert_eq!(
                host.pending_aps_enc_ack_count(),
                0,
                "lazy indirect TX expiry on poll must cancel pending_aps_enc_acks"
            );
            assert_eq!(
                host.drain_expired_indirect_tx_confirms(),
                alloc::vec![(child_short, aps_cnt)]
            );
            let _ = host.tick(expired_at + 60_000_000);
            assert!(host.shaper.take_canceled_tx_confirms().is_empty());
            assert!(host.drain_expired_indirect_tx_confirms().is_empty());
        }
    }

    #[test]
    fn r3_unsecured_join_via_router_same_short_clears_pending_queues() {
        use crate::aps_zcl::{UpdateDeviceCommand, UpdateDeviceStatus};

        const PAN_ID: u16 = 0x1A62;
        const COORD_IEEE: u64 = 0x0012_4B00_CAFE_BABE;
        const NWK_KEY: [u8; 16] = [0x42; 16];
        const CHANNEL: u8 = 15;

        let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
        let mut host = ZigbeeHost::new(cfg);
        host.permit_join(60, 1_000);

        let router_short = 0x4001u16;
        let router_ieee = 0x0015_8D00_4001_0001u64;
        let dev_short = 0x5301u16;
        let dev_ieee = 0x0015_8D00_5301_0001u64;
        let other_short = 0x5302u16;
        let other_ieee = 0x0015_8D00_5302_0002u64;

        host.import_backup_device(router_short, router_ieee, Some([0x10; 16]));
        host.import_backup_device(dev_short, dev_ieee, None);
        host.import_backup_device(other_short, other_ieee, Some([0x22; 16]));

        // Populate all three pending queues for both `dev` and `other`.
        host.record_pending_aps_enc_ack(
            dev_short,
            10,
            0x0006,
            1,
            1,
            false,
            30,
            alloc::vec![0xAA],
            1_000,
        );
        host.record_pending_aps_enc_ack(
            other_short,
            11,
            0x0006,
            1,
            1,
            false,
            30,
            alloc::vec![0xBB],
            1_000,
        );
        host.pending_tclk_cmd_retries.push(PendingTclkCmdRetry {
            src_short: dev_short,
            aps_counter: 12,
            aps_bytes: alloc::vec![0xCC],
            next_retry_us: 2_000,
            retries_left: 2,
            relay_override: [0u16; crate::nwk::MAX_SOURCE_ROUTE_HOPS],
            relay_override_len: 0,
            prioritized: false,
        });
        host.pending_tclk_cmd_retries.push(PendingTclkCmdRetry {
            src_short: other_short,
            aps_counter: 13,
            aps_bytes: alloc::vec![0xDD],
            next_retry_us: 2_000,
            retries_left: 2,
            relay_override: [0u16; crate::nwk::MAX_SOURCE_ROUTE_HOPS],
            relay_override_len: 0,
            prioritized: false,
        });
        host.enqueue_pending_direct_followup(dev_ieee, alloc::vec![0x01; 12], 1_000);
        host.enqueue_pending_direct_followup(other_ieee, alloc::vec![0x02; 12], 1_000);

        let ev = host
            .handle_update_device(
                router_short,
                UpdateDeviceCommand {
                    device_ieee: dev_ieee,
                    device_short: dev_short,
                    status: UpdateDeviceStatus::StandardUnsecuredJoin,
                },
                2_000,
            )
            .unwrap();
        assert!(matches!(ev, HostEvent::UpdateDevice { .. }));

        assert_eq!(host.pending_aps_enc_acks.len(), 1);
        assert_eq!(host.pending_aps_enc_acks[0].dst_short, other_short);
        assert_eq!(host.pending_tclk_cmd_retries.len(), 1);
        assert_eq!(host.pending_tclk_cmd_retries[0].src_short, other_short);
        assert_eq!(host.pending_direct_followups.len(), 1);
        assert_eq!(host.pending_direct_followups[0].device_ieee, other_ieee);
    }

    #[test]
    fn r3_relayed_device_annce_clears_direct_followup_and_zh04_fc_reset_parity() {
        use crate::aps_zcl::{
            ApsDeliveryMode, ApsFrameType, ApsHeader, UpdateDeviceCommand, UpdateDeviceStatus,
        };
        use crate::nwk::{
            NwkAuxSecHeader, NwkDiscoverRoute, NwkFrameControl, NwkFrameType, NwkHeader,
        };
        use ieee802154_core::frame::{
            build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
        };

        const PAN_ID: u16 = 0x1A62;
        const COORD_IEEE: u64 = 0x0012_4B00_CAFE_BABE;
        const NWK_KEY: [u8; 16] = [0x42; 16];
        const CHANNEL: u8 = 15;

        let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
        let mut host = ZigbeeHost::new(cfg);

        let router_short = 0x4001u16;
        let router_ieee = 0x0015_8D00_4001_0001u64;
        let dev_short = 0x5401u16;
        let dev_ieee = 0x0015_8D00_5401_0001u64;
        host.import_backup_device(router_short, router_ieee, Some([0x10; 16]));
        host.import_backup_device(dev_short, dev_ieee, Some([0x11; 16]));

        // Simulate prior NWK FC + SENT_EXT_NONCE + prev_nwk_incoming_fc + stale direct followup.
        {
            let rec = host.devices.get_mut(&dev_ieee).unwrap();
            rec.incoming_nwk_fc = 500;
            rec.flags |= DEV_FLAG_HAS_NWK_FC | DEV_FLAG_SENT_EXT_NONCE;
        }
        host.prev_nwk_incoming_fc.insert(dev_ieee, 499);
        host.enqueue_pending_direct_followup(dev_ieee, alloc::vec![0x55; 12], 1_000);

        // Authenticated router reports `Update-Device(TrustCenterRejoin)` for `dev`.
        let _ = host
            .handle_update_device(
                router_short,
                UpdateDeviceCommand {
                    device_ieee: dev_ieee,
                    device_short: dev_short,
                    status: UpdateDeviceStatus::TrustCenterRejoin,
                },
                2_000,
            )
            .unwrap();

        // Router relays `Device_annce` broadcast (1-hop MAC src = router_short != dev_short).
        let mut zdp_payload = [0u8; 12];
        zdp_payload[0] = 0x01; // ZDP seq
        zdp_payload[1..3].copy_from_slice(&dev_short.to_le_bytes());
        zdp_payload[3..11].copy_from_slice(&dev_ieee.to_le_bytes());
        zdp_payload[11] = 0x8E; // FFD router capability
        let aps_hdr = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Broadcast,
            ack_format: false,
            security: false,
            ack_request: false,
            extended_header: false,
            dst_endpoint: Some(0),
            group_id: None,
            cluster_id: Some(0x0013),
            profile_id: Some(0x0000),
            src_endpoint: Some(0),
            aps_counter: 1,
            ext_hdr: None,
        };
        let mut aps_buf = [0u8; 64];
        let aps_len = aps_hdr.try_encode_into(&mut aps_buf).unwrap();
        aps_buf[aps_len..aps_len + zdp_payload.len()].copy_from_slice(&zdp_payload);
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl {
                frame_type: NwkFrameType::Data,
                protocol_version: 2,
                discover_route: NwkDiscoverRoute::Suppress,
                multicast: false,
                security: true,
                source_route: false,
                dst_ieee: false,
                src_ieee: false,
                end_device_initiator: false,
            },
            dst_addr: 0xFFFD,
            src_addr: dev_short,
            radius: 10,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(1, router_ieee, 0);
        let secured_nwk = crate::nwk::encrypt_nwk_frame(
            &nwk_hdr,
            &aux,
            &aps_buf[..aps_len + zdp_payload.len()],
            &NWK_KEY,
        )
        .unwrap();
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(
            &FrameBuilder {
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
                    src_addr_mode: AddrMode::Short,
                },
                seq_num: Some(1),
                dst_pan_id: Some(PAN_ID),
                dst_addr: Addr::Short(0xFFFF),
                src_pan_id: None,
                src_addr: Addr::Short(router_short),
                aux_security: None,
                header_ies: &[],
                payload: &secured_nwk,
            },
            &mut psdu,
        )
        .unwrap();
        let spinel = wrap_stream_raw(&psdu[..psdu_len]);
        let ev = host.handle_spinel_rx(&spinel, 3_000).unwrap();
        assert!(matches!(ev, HostEvent::DeviceAnnounced { .. }));

        assert!(
            host.pending_direct_followups.is_empty(),
            "Device_annce must clear pending_direct_followups for the announcing device"
        );
        let rec = host.devices.get(&dev_ieee).unwrap();
        assert_eq!(rec.incoming_nwk_fc, 0);
        assert_eq!(rec.flags & DEV_FLAG_HAS_NWK_FC, 0);
        assert_eq!(
            rec.flags & DEV_FLAG_SENT_EXT_NONCE,
            0,
            "ZH-04 FC reset must clear DEV_FLAG_SENT_EXT_NONCE"
        );
        assert!(
            !host.prev_nwk_incoming_fc.contains_key(&dev_ieee),
            "ZH-04 FC reset must remove prev_nwk_incoming_fc"
        );
    }

    #[test]
    fn r4_tick_expires_unpolled_sleepy_aps_enc_ack_before_retry() {
        const PAN_ID: u16 = 0x1A62;
        const COORD_IEEE: u64 = 0x0012_4B00_CAFE_BABE;
        const NWK_KEY: [u8; 16] = [0x42; 16];
        const CHANNEL: u8 = 15;

        let child_short = 0x5202u16;
        let child_ieee = 0x0015_8D00_5202_0002u64;
        let aps_cnt = 77u8;

        let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
        let mut host = ZigbeeHost::new(cfg);
        host.import_backup_device(child_short, child_ieee, Some([0xBB; 16]));
        host.upsert_neighbor(NeighborEntry {
            short_addr: child_short,
            ext_addr: Some(child_ieee),
            device_type: crate::nwk::DeviceType::EndDevice,
            incoming_cost: 1,
            outgoing_cost: 1,
            age: 0,
            lqi: 200,
            last_seen_us: 0,
        });
        host.sleepy_neighbors.insert(child_short);
        assert!(host.is_sleepy_reply_target(child_short, 0));

        assert!(host.enqueue_indirect_tx_inner(
            child_ieee,
            alloc::vec![0x61, 0x88, 0x01, 0x62, 0x1A, 0x02, 0x52, 0x00, 0x00, 0x00, 0x00],
            0,
            Some(aps_cnt),
        ));
        host.record_pending_aps_enc_ack(
            child_short,
            aps_cnt,
            0x0006,
            1,
            1,
            false,
            30,
            alloc::vec![0x00, 0x01, 0x06, 0x00, 0x04, 0x01, 0x01, aps_cnt, 0xAB],
            0,
        );

        for &ts in &[1_600_000u64, 3_200_000, 4_800_000, 6_400_000] {
            let _ = host.tick(ts);
            assert_eq!(host.indirect_tx_len(child_ieee), 1);
            assert_eq!(host.pending_aps_enc_ack_count(), 1);
            assert!(host.drain_expired_indirect_tx_confirms().is_empty());
        }

        // At 8_000_000 us (> MAC_TRANSACTION_PERSISTENCE_TIME_US = 7_680_000 us),
        // `expire_indirect_tx` must run before `tick_pending_aps_enc_acks` so the
        // unpolled indirect frame expires cleanly instead of being re-enqueued.
        let _ = host.tick(8_000_000);
        assert_eq!(host.indirect_tx_len(child_ieee), 0);
        assert_eq!(host.pending_aps_enc_ack_count(), 0);
        assert_eq!(
            host.drain_expired_indirect_tx_confirms(),
            alloc::vec![(child_short, aps_cnt)]
        );
    }

    #[test]
    fn tr_r1_next_wakeup_us_folds_all_host_timer_sources() {
        let mut cfg = ZigbeeHostConfig::new(0x1A62, 0x0012_4B00_CAFE_BABE, [0x42; 16], 15);
        cfg.mtorr_period_us = None;
        let mut host = ZigbeeHost::new(cfg);
        host.set_periodic_link_status(false);
        assert_eq!(host.next_wakeup_us(1_000), None);

        // 1. pending_direct_followups
        host.pending_direct_followups.push(PendingDirectFollowup {
            device_ieee: 0x1111,
            psdu: alloc::vec![0x01, 0x02],
            next_tx_us: 50_000,
            retries_left: 1,
            initial_sent: false,
        });
        assert_eq!(host.next_wakeup_us(1_000), Some(50_000));
        // Past timestamp clamps to now_us.
        assert_eq!(host.next_wakeup_us(60_000), Some(60_000));
        host.pending_direct_followups.clear();

        // 2. delayed_broadcast_relays
        let nwk_hdr = crate::nwk::NwkHeader {
            frame_ctrl: crate::nwk::NwkFrameControl::data_secured(),
            dst_addr: 0xFFFC,
            src_addr: 0x1234,
            radius: 30,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        host.delayed_broadcast_relays.push(DelayedBroadcastRelay {
            nwk_hdr: nwk_hdr.clone(),
            nwk_payload: alloc::vec![0x01],
            due_us: 40_000,
            passive_ack: false,
            expected_relayers: Vec::new(),
            quorum_remaining: 0,
        });
        assert_eq!(host.next_wakeup_us(1_000), Some(40_000));
        host.delayed_broadcast_relays.clear();

        // 3. pending_tclk_cmd_retries
        host.pending_tclk_cmd_retries.push(PendingTclkCmdRetry {
            src_short: 0x1234,
            aps_counter: 1,
            aps_bytes: alloc::vec![0x01],
            relay_override: [0u16; crate::nwk::MAX_SOURCE_ROUTE_HOPS],
            relay_override_len: 0,
            next_retry_us: 35_000,
            retries_left: 1,
            prioritized: false,
        });
        assert_eq!(host.next_wakeup_us(1_000), Some(35_000));
        host.pending_tclk_cmd_retries.clear();

        // 4. pending_tunnel_retries
        host.pending_tunnel_retries.push(PendingTunnelRetry {
            device_ieee: 0x2222,
            parent_short: 0x1234,
            outer_aps_bytes: alloc::vec![0x01],
            require_pending_join_timeout: false,
            next_retry_us: 30_000,
            retries_left: 1,
        });
        assert_eq!(host.next_wakeup_us(1_000), Some(30_000));
        host.pending_tunnel_retries.clear();

        // 5. pending_aps_enc_acks
        host.record_pending_aps_enc_ack(
            0x1234,
            9,
            0x0006,
            1,
            1,
            false,
            30,
            alloc::vec![0x01],
            10_000,
        );
        assert_eq!(
            host.next_wakeup_us(1_000),
            Some(10_000 + APS_ENC_ACK_RETRY_INTERVAL_US)
        );
        host.pending_aps_enc_acks.clear();

        // 6. pending_passive_acks
        host.pending_passive_acks.push(PendingBroadcastPassiveAck {
            nwk_hdr,
            nwk_payload: alloc::vec![0x01],
            expected_relayers: alloc::vec![0x1234],
            quorum_remaining: 1,
            retries_left: 1,
            next_retry_us: 25_000,
        });
        assert_eq!(host.next_wakeup_us(1_000), Some(25_000));
        host.pending_passive_acks.clear();

        // 7. pending_join_timeouts
        host.pending_join_timeouts.insert(
            0x3333,
            PendingJoinTimeout {
                parent_short: 0x0000,
                device_short: 0x2345,
                deadline_us: 20_000,
                is_direct_end_device: false,
                rx_on_when_idle: true,
            },
        );
        assert_eq!(host.next_wakeup_us(1_000), Some(20_000));
        host.pending_join_timeouts.clear();

        // 8. next_indirect_tx_expiry_us
        assert!(host.enqueue_indirect_tx_inner(0x4444, alloc::vec![0x01, 0x02], 5_000, None));
        assert_eq!(
            host.next_wakeup_us(1_000),
            Some(5_000 + MAC_TRANSACTION_PERSISTENCE_TIME_US)
        );
        host.remove_indirect_tx_entry(0x4444);

        // 9. periodic_link_status_enabled (next_link_status_due_us + link_status_warmup_due_us)
        host.set_periodic_link_status(true);
        assert_eq!(host.next_wakeup_us(1_000), Some(1_000));
        host.next_link_status_due_us = Some(90_000);
        host.link_status_warmup_due_us = Some(15_000);
        assert_eq!(host.next_wakeup_us(1_000), Some(15_000));
        host.set_periodic_link_status(false);

        // 10. config.mtorr_period_us + next_mtorr_due_us
        host.set_periodic_mtorr_us(Some(60_000_000));
        assert_eq!(host.next_wakeup_us(1_000), Some(1_000));
        host.next_mtorr_due_us = Some(80_000);
        assert_eq!(host.next_wakeup_us(1_000), Some(80_000));
        host.set_periodic_mtorr_us(None);

        // 11. end_device_children + next_child_aging_due_us
        host.add_end_device_child(0x5555);
        host.next_child_aging_due_us = 12_000;
        assert_eq!(host.next_wakeup_us(1_000), Some(12_000));
        assert_eq!(host.next_wakeup_us(15_000), Some(15_000));
    }

    #[test]
    fn tr_r1_expired_indirect_tx_confirms_capped_and_overflow_eviction_aborts_in_flight() {
        let cfg = ZigbeeHostConfig::new(0x1A62, 0x0012_4B00_CAFE_BABE, [0x42; 16], 15);
        let mut host = ZigbeeHost::new(cfg);

        // 1. Cap at MAX_APS_TX_FAILURES (FIFO eviction).
        for i in 0..(MAX_APS_TX_FAILURES + 5) {
            host.record_expired_indirect_tx_confirm(0x1000, i as u8);
        }
        let drained = host.drain_expired_indirect_tx_confirms();
        assert_eq!(drained.len(), MAX_APS_TX_FAILURES);
        assert_eq!(drained[0], (0x1000, 5));
        assert_eq!(
            drained[MAX_APS_TX_FAILURES - 1],
            (0x1000, (MAX_APS_TX_FAILURES + 4) as u8)
        );

        // 2. Overflow eviction in enqueue_indirect_tx_with_all_flags aborts in-flight + enc-ack
        //    and records expired indirect TX confirm for the evicted APS counter.
        let child_short = 0x5210u16;
        let child_ieee = 0x0015_8D00_5210_0001u64;
        host.import_backup_device(child_short, child_ieee, Some([0xCC; 16]));

        // Put APS counter 1 into shaper in_flight and pending_aps_enc_acks.
        let c1 = host
            .shaper
            .enqueue_unicast_with_options(
                child_short,
                1,
                1,
                0x0006,
                0x0104,
                true,
                30,
                crate::storm_shaper::InlinePayload::from_slice(&[0x11, 0x01, 0x01]),
            )
            .unwrap();
        let mut sched = Vec::new();
        host.shaper.tick_host_into(1_000, &mut sched);
        assert!(host.shaper.get_in_flight(child_short, c1).is_some());
        host.record_pending_aps_enc_ack(
            child_short,
            c1,
            0x0006,
            1,
            1,
            false,
            30,
            alloc::vec![0x01],
            1_000,
        );

        // Enqueue MAX_INDIRECT_TX_PER_DEVICE entries starting with c1, then 1 more to overflow.
        assert!(host.enqueue_indirect_tx_inner(
            child_ieee,
            alloc::vec![0x61, 0x88, 0x01, 0x62, 0x1A, 0x10, 0x52, 0x00, 0x00],
            1_000,
            Some(c1),
        ));
        for i in 1..=MAX_INDIRECT_TX_PER_DEVICE {
            assert!(host.enqueue_indirect_tx_inner(
                child_ieee,
                alloc::vec![0x61, 0x88, i as u8, 0x62, 0x1A, 0x10, 0x52, 0x00, 0x00],
                1_000 + i as u64,
                Some(c1.wrapping_add(i as u8)),
            ));
        }

        assert!(
            host.shaper.get_in_flight(child_short, c1).is_none(),
            "evicted indirect TX entry must abort matching shaper in_flight"
        );
        assert!(
            !host.has_pending_aps_enc_ack(child_short, c1),
            "evicted indirect TX entry must cancel matching pending_aps_enc_ack"
        );
        assert_eq!(
            host.drain_expired_indirect_tx_confirms(),
            alloc::vec![(child_short, c1)]
        );
    }

    #[test]
    fn tr_r1_passively_seeded_neighbors_pruned_on_eviction_and_cleanup() {
        let cfg = ZigbeeHostConfig::new(0x1A62, 0x0012_4B00_CAFE_BABE, [0x42; 16], 15);
        let mut host = ZigbeeHost::new(cfg);

        // 1. purge_device_state prunes passively_seeded_neighbors.
        host.import_backup_device(0x2001, 0x0015_8D00_0000_2001, None);
        host.passively_seeded_neighbors.insert(0x2001);
        host.purge_device_state(0x2001, 0x0015_8D00_0000_2001);
        assert!(!host.passively_seeded_neighbors.contains(&0x2001));

        // 2. cleanup_displaced_ieee_binding prunes passively_seeded_neighbors.
        host.passively_seeded_neighbors.insert(0x2002);
        host.cleanup_displaced_ieee_binding(
            0x2002,
            0x0015_8D00_0000_2002,
            0x0015_8D00_0000_2099,
            false,
        );
        assert!(!host.passively_seeded_neighbors.contains(&0x2002));

        // 3. cleanup_evicted_short_binding prunes passively_seeded_neighbors.
        host.passively_seeded_neighbors.insert(0x2003);
        host.cleanup_evicted_short_binding(0x2003, 0x2004, 0x0015_8D00_0000_2003);
        assert!(!host.passively_seeded_neighbors.contains(&0x2003));

        // 4. handle_direct_child_roamed prunes passively_seeded_neighbors.
        let child_ieee = 0x0015_8D00_0000_2005;
        host.import_backup_device(0x2005, child_ieee, None);
        host.add_end_device_child(child_ieee);
        host.passively_seeded_neighbors.insert(0x2005);
        host.handle_direct_child_roamed(0x3000, 0x2005, child_ieee);
        assert!(!host.passively_seeded_neighbors.contains(&0x2005));

        // 5. tick_link_status router eviction prunes passively_seeded_neighbors.
        host.upsert_neighbor(NeighborEntry {
            short_addr: 0x2006,
            ext_addr: None,
            device_type: crate::nwk::DeviceType::Router,
            incoming_cost: 1,
            outgoing_cost: 0,
            age: crate::LINK_STATUS_MAX_MISSED + 2,
            lqi: 200,
            last_seen_us: 0,
        });
        host.passively_seeded_neighbors.insert(0x2006);
        let _ = host.tick_link_status(20_000_000);
        assert!(!host.passively_seeded_neighbors.contains(&0x2006));

        // 6. upsert_neighbor capacity eviction prunes passively_seeded_neighbors.
        let mut host2 = ZigbeeHost::new(ZigbeeHostConfig::new(
            0x1A62,
            0x0012_4B00_CAFE_BABE,
            [0x42; 16],
            15,
        ));
        for i in 0..(crate::nwk::MAX_NEIGHBORS + 1) {
            let short = 0x4000u16 + i as u16;
            host2.upsert_neighbor(NeighborEntry {
                short_addr: short,
                ext_addr: None,
                device_type: crate::nwk::DeviceType::Router,
                incoming_cost: 1,
                outgoing_cost: 0,
                age: if i == 0 { 10 } else { 0 },
                lqi: 100,
                last_seen_us: i as u64,
            });
            if i == 0 {
                host2.passively_seeded_neighbors.insert(short);
            }
        }
        assert!(
            !host2.passively_seeded_neighbors.contains(&0x4000),
            "evicted neighbor must be pruned from passively_seeded_neighbors"
        );
    }

    #[test]
    fn tr_r2_expire_indirect_tx_runs_before_shaper_tick_no_duplicate_confirm() {
        let cfg = ZigbeeHostConfig::new(0x1A62, 0x0012_4B00_CAFE_BABE, [0x42; 16], 15);
        let mut host = ZigbeeHost::new(cfg);
        let child_ieee = 0x0015_8D00_0000_7711;
        let child_short = 0x7711;
        host.import_backup_device(child_short, child_ieee, None);
        host.add_end_device_child(child_ieee);
        host.upsert_neighbor(NeighborEntry {
            short_addr: child_short,
            ext_addr: Some(child_ieee),
            device_type: crate::nwk::DeviceType::EndDevice,
            incoming_cost: 1,
            outgoing_cost: 1,
            age: 0,
            lqi: 200,
            last_seen_us: 1_000,
        });

        let aps_counter = host
            .shaper
            .enqueue_unicast_with_options(
                child_short,
                1,
                1,
                0x0006,
                0x0104,
                true,
                30,
                crate::storm_shaper::InlinePayload::from_slice(&[0x11, 0x01, 0x01]),
            )
            .unwrap();
        let mut sched = Vec::new();
        host.shaper.tick_host_into(1_000, &mut sched);
        assert!(host
            .shaper
            .get_in_flight(child_short, aps_counter)
            .is_some());

        assert!(host.enqueue_indirect_tx_inner(
            child_ieee,
            alloc::vec![0x61, 0x88, 0x01, 0x62, 0x1A, 0x11, 0x77, 0x00, 0x00],
            1_000,
            Some(aps_counter),
        ));

        // Jump past both MAC_TRANSACTION_PERSISTENCE_TIME_US (7.68 s) and shaper ACK timeout
        // in a single tick. expire_indirect_tx must run BEFORE shaper.tick_host_into so the
        // in-flight entry is canceled and never emits a duplicate APS TX failure or retry.
        let far_future = 1_000 + MAC_TRANSACTION_PERSISTENCE_TIME_US + 10_000_000;
        let _ = host.tick(far_future);

        assert_eq!(
            host.drain_expired_indirect_tx_confirms(),
            alloc::vec![(child_short, aps_counter)],
            "expired indirect TX confirm must be recorded once"
        );
        assert!(
            host.drain_aps_tx_failures().is_empty(),
            "shaper must not emit a duplicate APS TX failure after indirect TX expiry"
        );
        assert!(
            host.shaper
                .get_in_flight(child_short, aps_counter)
                .is_none(),
            "in-flight entry must be removed"
        );
    }

    #[test]
    fn tr_r2_route_failover_skips_sleepy_reply_target() {
        let cfg = ZigbeeHostConfig::new(0x1A62, 0x0012_4B00_CAFE_BABE, [0x42; 16], 15);
        let mut host = ZigbeeHost::new(cfg);
        let sleepy_ieee = 0x0015_8D00_0000_7722;
        let sleepy_short = 0x7722;
        host.import_backup_device(sleepy_short, sleepy_ieee, None);
        host.pending_rejoin_sleepy.insert(sleepy_ieee, 1_000);
        // Seed a source route for the sleepy target so failover would drop it if not skipped.
        host.source_routes
            .insert(sleepy_short, alloc::vec![0x1234], 1_000);
        assert!(host.source_routes.get(sleepy_short).is_some());

        // Arm an in-flight unicast whose retry triggers RouteFailover.
        let aps_counter = host
            .shaper
            .enqueue_unicast_with_options(
                sleepy_short,
                1,
                1,
                0x0006,
                0x0104,
                true,
                30,
                crate::storm_shaper::InlinePayload::from_slice(&[0x11, 0x02, 0x01]),
            )
            .unwrap();
        let mut sched = Vec::new();
        host.shaper.tick_host_into(1_000, &mut sched);
        assert!(host
            .shaper
            .get_in_flight(sleepy_short, aps_counter)
            .is_some());

        let _ = host.tick(5_000_000);

        // Source route must remain intact (failover skipped for sleepy target).
        assert!(
            host.source_routes.get(sleepy_short).is_some(),
            "RouteFailover must be skipped for sleepy reply targets"
        );
        assert!(
            host.last_failover_mtorr_us.is_none(),
            "RouteFailover must not trigger failover MTORR for sleepy reply targets"
        );
    }

    #[test]
    fn tr_r2_restore_snapshot_different_network_resets_shaper() {
        let cfg = ZigbeeHostConfig::new(0x1A62, 0x0012_4B00_CAFE_BABE, [0x42; 16], 15);
        let mut host = ZigbeeHost::new(cfg);

        let aps_counter = host
            .shaper
            .enqueue_unicast_with_options(
                0x2222,
                1,
                1,
                0x0006,
                0x0104,
                true,
                30,
                crate::storm_shaper::InlinePayload::from_slice(&[0x11, 0x01, 0x01]),
            )
            .unwrap();
        let mut sched = Vec::new();
        host.shaper.tick_host_into(1_000, &mut sched);
        assert!(host.shaper.get_in_flight(0x2222, aps_counter).is_some());

        // Export a snapshot from a different PAN/EPID and restore it.
        let other_cfg = ZigbeeHostConfig::new(0x2B73, 0x0012_4B00_DEAD_BEEF, [0x99; 16], 20);
        let other_host = ZigbeeHost::new(other_cfg);
        let snap = other_host.export_snapshot();
        host.restore_snapshot(&snap);

        assert!(
            host.shaper.get_in_flight(0x2222, aps_counter).is_none(),
            "restoring a different network snapshot must reset HostShaper state"
        );
    }

    #[test]
    fn tr_r2_force_direct_suppresses_nwk_route_discovery() {
        let cfg = ZigbeeHostConfig::new(0x1A62, 0x0012_4B00_CAFE_BABE, [0x42; 16], 15);
        let mut host = ZigbeeHost::new(cfg);
        let mut out = [0u8; 3 + MAX_PSDU_LEN];
        let len = host
            .build_encrypted_nwk_data_spinel_with_ieee_radius_inner(
                0x3333,
                None,
                None,
                true,
                true,
                None,
                30,
                &[0x00, 0x01, 0x02, 0x03],
                &mut out,
            )
            .expect("build direct NWK frame");
        let psdu = &out[3..len];
        let mac = ieee802154_core::frame::parse_frame(psdu).expect("valid MAC frame");
        let nwk_fcf = crate::nwk::NwkFrameControl::from_u16(u16::from_le_bytes([
            mac.payload[0],
            mac.payload[1],
        ]))
        .expect("valid NWK FCF");
        assert_eq!(
            nwk_fcf.discover_route,
            crate::nwk::NwkDiscoverRoute::Suppress,
            "force_direct unicast must suppress NWK route discovery"
        );
    }

    #[test]
    fn tr_r2_fill_indirect_tx_src_match_addrs_reuses_caller_buffers() {
        let cfg = ZigbeeHostConfig::new(0x1A62, 0x0012_4B00_CAFE_BABE, [0x42; 16], 15);
        let mut host = ZigbeeHost::new(cfg);
        let ieee_a = 0x0015_8D00_0000_0001;
        let ieee_b = 0x0015_8D00_0000_0002;
        host.import_backup_device(0x5002, ieee_a, None);
        host.import_backup_device(0x5001, ieee_b, None);
        assert!(host.enqueue_indirect_tx_inner(ieee_a, alloc::vec![0x01], 100, None));
        assert!(host.enqueue_indirect_tx_inner(ieee_b, alloc::vec![0x02], 200, None));

        let mut short_buf = alloc::vec![0xDEAD; 8];
        let mut ext_buf = alloc::vec![0xCAFE; 8];
        let short_ptr = short_buf.as_ptr();
        let ext_ptr = ext_buf.as_ptr();

        host.fill_indirect_tx_src_match_addrs(&mut short_buf, &mut ext_buf);
        assert_eq!(short_buf, alloc::vec![0x5001, 0x5002]);
        assert_eq!(ext_buf, alloc::vec![ieee_a, ieee_b]);
        assert_eq!(short_buf.as_ptr(), short_ptr, "must reuse short_out buffer");
        assert_eq!(ext_buf.as_ptr(), ext_ptr, "must reuse ext_out buffer");
    }

    #[test]
    fn tr_r4_no_ack_streak_bounded_at_64_and_cleared_on_purge() {
        let cfg = ZigbeeHostConfig::new(0x1A62, 0x0012_4B00_CAFE_BABE, [0x42; 16], 15);
        let mut host = ZigbeeHost::new(cfg);

        // Insert 80 distinct NO_ACK destinations within a 10 s window (< NO_ACK_STREAK_RESET_US).
        for i in 0u16..80 {
            let dst = 0x1000 + i;
            let now_us = 1_000_000 + u64::from(i) * 1_000;
            host.handle_mac_no_ack_for_dst(dst, now_us);
            assert!(
                host.no_ack_streak.len() <= 64,
                "no_ack_streak must stay strictly bounded at <= 64, got {}",
                host.no_ack_streak.len()
            );
        }
        assert_eq!(host.no_ack_streak.len(), 64);
        // Oldest 16 destinations (0x1000..0x1010) must have been evicted; newest 64 retained.
        for i in 0u16..16 {
            assert!(!host.no_ack_streak.contains_key(&(0x1000 + i)));
        }
        for i in 16u16..80 {
            assert!(host.no_ack_streak.contains_key(&(0x1000 + i)));
        }

        // purge_device_state clears no_ack_streak for both mapped_short and fallback short_addr.
        let mapped_short = 0x2222;
        let mapped_ieee = 0x0015_8D00_0000_2222;
        host.import_backup_device(mapped_short, mapped_ieee, None);
        host.handle_mac_no_ack_for_dst(mapped_short, 2_000_000);
        assert!(host.no_ack_streak.contains_key(&mapped_short));
        host.purge_device_state(mapped_short, mapped_ieee);
        assert!(
            !host.no_ack_streak.contains_key(&mapped_short),
            "purge_device_state must clear mapped_short from no_ack_streak"
        );

        let fallback_short = 0x2223;
        let fallback_ieee = 0x0015_8D00_0000_2223;
        host.handle_mac_no_ack_for_dst(fallback_short, 2_001_000);
        assert!(host.no_ack_streak.contains_key(&fallback_short));
        host.purge_device_state(fallback_short, fallback_ieee);
        assert!(
            !host.no_ack_streak.contains_key(&fallback_short),
            "purge_device_state must clear fallback short_addr from no_ack_streak"
        );
    }

    #[test]
    fn tr_r4_delayed_broadcast_relay_quorum_satisfied_during_jitter_skips_passive_ack() {
        let mut cfg = ZigbeeHostConfig::new(0x1A62, 0x0012_4B00_CAFE_BABE, [0x42; 16], 15);
        cfg.passive_ack_retries = 2;
        let mut host = ZigbeeHost::new(cfg);

        let nwk_hdr = crate::nwk::NwkHeader {
            frame_ctrl: crate::nwk::NwkFrameControl::data_secured(),
            dst_addr: crate::nwk::NWK_BROADCAST_ROUTERS,
            src_addr: 0x3333,
            radius: 5,
            seq_num: 42,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let expected = alloc::vec![0x1001, 0x1002, 0x1003, 0x1004, 0x1005];
        host.delayed_broadcast_relays.push(DelayedBroadcastRelay {
            nwk_hdr,
            nwk_payload: alloc::vec![0x01, 0x02],
            due_us: 100_000,
            passive_ack: true,
            expected_relayers: expected,
            quorum_remaining: 3,
        });

        // 3 of 5 relayers rebroadcast during the jitter window -> quorum_remaining reaches 0
        // even though 2 relayers remain in expected_relayers.
        host.cancel_broadcast_passive_ack(0x3333, 42, 0x1001);
        host.cancel_broadcast_passive_ack(0x3333, 42, 0x1002);
        host.cancel_broadcast_passive_ack(0x3333, 42, 0x1003);
        assert_eq!(host.delayed_broadcast_relays[0].expected_relayers.len(), 2);
        assert_eq!(host.delayed_broadcast_relays[0].quorum_remaining, 0);

        // When the delayed relay transmits at due_us, no passive-ACK retry should be armed.
        host.tick_with(100_000, |_| {});
        assert!(host.delayed_broadcast_relays.is_empty());
        assert!(
            host.pending_passive_acks.is_empty(),
            "passive-ACK retry must not be armed when quorum was already met during jitter"
        );
    }
}
