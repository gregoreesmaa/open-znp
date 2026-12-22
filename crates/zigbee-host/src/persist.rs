// SPDX-License-Identifier: MIT OR Apache-2.0

//! Non-volatile storage (`NvStore`) abstraction for Zigbee coordinator persistence
//! (Zigbee PRO `05-3474-23` §3.5 / §4.4 & BDB `13-0402` §7.1).
//!
//! Designed for `#![no_std]` + `alloc` targets so both ESP32-S3 NVS flash partitions and
//! host-side file/database backends can persist PAN ID, extended PAN ID, network key,
//! outgoing NWK/APS frame counters, Trust Center link keys, and device/neighbor tables
//! across reboots.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Magic header for versioned [`CoordinatorSnapshot`] TLV blobs (`"ZBHS"`).
pub const SNAPSHOT_MAGIC: [u8; 4] = *b"ZBHS";
/// Current [`CoordinatorSnapshot`] binary TLV schema version (`2`).
///
/// Version 2 requires a trailing `TAG_CRC32` TLV over the entire preceding header+payload.
/// Version 1 snapshots remain accepted by [`decode_snapshot`] for backward compatibility with
/// existing NVS partitions.
///
/// Extended per-device metadata (`has_nwk_fc`, `has_aps_fc`, `is_end_device`,
/// `rx_on_when_idle`, `end_device_timeout_idx`) is appended as backward-compatible trailing
/// bytes inside `TAG_DEVICE_ENTRY` (21/37 bytes vs legacy 19/35 bytes).
pub const SNAPSHOT_VERSION: u16 = 2;

const SNAPSHOT_HEADER_LEN: usize = 10; // magic(4) + version(2) + payload_len(4)
const TLV_HEADER_LEN: usize = 3; // tag(1) + len(2)

const TAG_PAN_ID: u8 = 0x01;
const TAG_EXTENDED_PAN_ID: u8 = 0x02;
const TAG_EXT_ADDR: u8 = 0x03;
const TAG_CHANNEL: u8 = 0x04;
const TAG_NWK_UPDATE_ID: u8 = 0x05;
const TAG_NWK_KEY: u8 = 0x06;
const TAG_NWK_KEY_SEQ: u8 = 0x07;
const TAG_OUTGOING_NWK_FC: u8 = 0x08;
const TAG_TC_LINK_KEY: u8 = 0x09;
const TAG_OUTGOING_APS_FC: u8 = 0x0A;
const TAG_DEVICE_ENTRY: u8 = 0x10;
const TAG_GP_KEY: u8 = 0x11;
const TAG_GP_REPLAY: u8 = 0x12;
const TAG_SOURCE_ROUTE: u8 = 0x13;
const TAG_CRC32: u8 = 0xFE;

/// Maximum number of device entries decoded from a [`CoordinatorSnapshot`].
pub const MAX_SNAPSHOT_DEVICES: usize = crate::host::MAX_DEVICES;
/// Maximum number of Green Power key entries decoded from a [`CoordinatorSnapshot`].
pub const MAX_SNAPSHOT_GP_KEYS: usize = 32;
/// Maximum number of Green Power replay counter entries decoded from a [`CoordinatorSnapshot`].
pub const MAX_SNAPSHOT_GP_REPLAY: usize = 32;
/// Maximum number of primary source route entries decoded from a [`CoordinatorSnapshot`].
pub const MAX_SNAPSHOT_SOURCE_ROUTES: usize = crate::nwk::MAX_SOURCE_ROUTE_DESTS;

/// 16-entry nibble lookup table for IEEE 802.3 CRC-32 (`0xEDB88320`, 64 B flash, 0 B SRAM).
const CRC32_NIBBLE_TABLE: [u32; 16] = {
    let mut table = [0u32; 16];
    let mut i = 0;
    while i < 16 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 4 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Incremental IEEE 802.3 CRC-32 hasher (`0xEDB88320`, 4 B state).
pub(crate) struct Crc32Hasher {
    state: u32,
}

impl Crc32Hasher {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self { state: 0xFFFF_FFFF }
    }

    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        let mut crc = self.state;
        for &b in data {
            crc ^= u32::from(b);
            crc = (crc >> 4) ^ CRC32_NIBBLE_TABLE[(crc & 0x0F) as usize];
            crc = (crc >> 4) ^ CRC32_NIBBLE_TABLE[(crc & 0x0F) as usize];
        }
        self.state = crc;
    }

    #[inline]
    pub(crate) const fn finalize(self) -> u32 {
        !self.state
    }
}

/// Compute IEEE 802.3 CRC-32 (`0xEDB88320` reflected polynomial).
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut hasher = Crc32Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

/// Errors returned by [`NvStore`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvError {
    /// Key does not exist in non-volatile storage.
    NotFound,
    /// Caller-supplied output buffer is smaller than the stored value.
    BufferTooSmall {
        /// Exact byte length of the stored value.
        needed: usize,
        /// Capacity of the caller-supplied output slice.
        available: usize,
    },
    /// Key is empty or invalid for the underlying backend.
    InvalidKey,
    /// Underlying flash partition or quota is exhausted.
    StorageFull,
    /// Generic backend I/O or integrity error.
    BackendError,
}

impl fmt::Display for NvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("NV key not found"),
            Self::BufferTooSmall { needed, available } => write!(
                f,
                "NV buffer too small: needed {needed} bytes, available {available}"
            ),
            Self::InvalidKey => f.write_str("invalid NV key"),
            Self::StorageFull => f.write_str("NV storage full"),
            Self::BackendError => f.write_str("NV storage backend error"),
        }
    }
}

impl core::error::Error for NvError {}

/// `#![no_std]` key-value non-volatile storage trait for ESP32-S3 NVS and host backends.
pub trait NvStore {
    /// Read the value for `key` into `out`, returning the number of bytes written.
    ///
    /// Returns [`NvError::NotFound`] if `key` is absent, or [`NvError::BufferTooSmall`]
    /// if `out.len()` is smaller than the stored value.
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, NvError>;

    /// Write (insert or overwrite) `value` under `key`.
    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), NvError>;

    /// Delete `key` if present. Returns `Ok(true)` if a value was removed, `Ok(false)` if absent.
    fn delete(&mut self, key: &str) -> Result<bool, NvError>;

    /// Return the stored byte length of `key`, or `Ok(None)` if absent.
    fn len(&self, key: &str) -> Result<Option<usize>, NvError>;

    /// Return `true` if `key` is absent or has length `0`.
    fn is_empty(&self, key: &str) -> Result<bool, NvError> {
        Ok(self.len(key)?.unwrap_or(0) == 0)
    }

    /// Convenience helper that allocates a `Vec<u8>` sized to the stored value and reads it.
    fn read_vec(&self, key: &str) -> Result<Vec<u8>, NvError> {
        let Some(size) = self.len(key)? else {
            return Err(NvError::NotFound);
        };
        let mut buf = vec![0u8; size];
        let written = self.read(key, &mut buf)?;
        buf.truncate(written);
        Ok(buf)
    }
}

/// Deterministic in-memory [`NvStore`] backed by [`BTreeMap`] for tests and virtual simulations.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct MemNvStore {
    entries: BTreeMap<String, Vec<u8>>,
}

impl fmt::Debug for MemNvStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemNvStore")
            .field("entry_count", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl Drop for MemNvStore {
    fn drop(&mut self) {
        for val in self.entries.values_mut() {
            val.zeroize();
        }
    }
}

impl MemNvStore {
    /// Create an empty in-memory NV store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the number of stored keys.
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Remove all stored entries, zeroizing their value buffers first.
    pub fn clear(&mut self) {
        for val in self.entries.values_mut() {
            val.zeroize();
        }
        self.entries.clear();
    }
}

impl NvStore for MemNvStore {
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, NvError> {
        if key.is_empty() {
            return Err(NvError::InvalidKey);
        }
        let Some(val) = self.entries.get(key) else {
            return Err(NvError::NotFound);
        };
        if out.len() < val.len() {
            return Err(NvError::BufferTooSmall {
                needed: val.len(),
                available: out.len(),
            });
        }
        out[..val.len()].copy_from_slice(val);
        Ok(val.len())
    }

    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), NvError> {
        if key.is_empty() {
            return Err(NvError::InvalidKey);
        }
        if let Some(mut old) = self.entries.insert(key.to_string(), value.to_vec()) {
            old.zeroize();
        }
        Ok(())
    }

    fn delete(&mut self, key: &str) -> Result<bool, NvError> {
        if key.is_empty() {
            return Err(NvError::InvalidKey);
        }
        if let Some(mut old) = self.entries.remove(key) {
            old.zeroize();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn len(&self, key: &str) -> Result<Option<usize>, NvError> {
        if key.is_empty() {
            return Err(NvError::InvalidKey);
        }
        Ok(self.entries.get(key).map(Vec::len))
    }
}

const DEV_META_HAS_NWK_FC: u8 = 1 << 0;
const DEV_META_HAS_APS_FC: u8 = 1 << 1;
const DEV_META_IS_END_DEVICE: u8 = 1 << 2;
const DEV_META_RX_ON_WHEN_IDLE: u8 = 1 << 3;
const DEV_META_HAS_ED_TIMEOUT: u8 = 1 << 4;

/// Per-device persistent entry stored inside a [`CoordinatorSnapshot`].
#[derive(Clone, Eq)]
pub struct DeviceSnapshotEntry {
    pub ieee_addr: u64,
    pub short_addr: u16,
    pub incoming_nwk_fc: u32,
    pub incoming_aps_fc: u32,
    pub link_key: Option<[u8; 16]>,
    pub has_nwk_fc: bool,
    pub has_aps_fc: bool,
    pub is_end_device: bool,
    pub rx_on_when_idle: bool,
    pub end_device_timeout_idx: Option<u8>,
}

impl PartialEq for DeviceSnapshotEntry {
    fn eq(&self, other: &Self) -> bool {
        let keys_eq = match (&self.link_key, &other.link_key) {
            (Some(a), Some(b)) => bool::from(a.ct_eq(b)),
            (None, None) => true,
            _ => false,
        };
        self.ieee_addr == other.ieee_addr
            && self.short_addr == other.short_addr
            && self.incoming_nwk_fc == other.incoming_nwk_fc
            && self.incoming_aps_fc == other.incoming_aps_fc
            && self.has_nwk_fc == other.has_nwk_fc
            && self.has_aps_fc == other.has_aps_fc
            && self.is_end_device == other.is_end_device
            && self.rx_on_when_idle == other.rx_on_when_idle
            && self.end_device_timeout_idx == other.end_device_timeout_idx
            && keys_eq
    }
}

impl fmt::Debug for DeviceSnapshotEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceSnapshotEntry")
            .field("ieee_addr", &self.ieee_addr)
            .field("short_addr", &self.short_addr)
            .field("incoming_nwk_fc", &self.incoming_nwk_fc)
            .field("incoming_aps_fc", &self.incoming_aps_fc)
            .field("has_nwk_fc", &self.has_nwk_fc)
            .field("has_aps_fc", &self.has_aps_fc)
            .field("is_end_device", &self.is_end_device)
            .field("rx_on_when_idle", &self.rx_on_when_idle)
            .field("end_device_timeout_idx", &self.end_device_timeout_idx)
            .field(
                "link_key",
                &if self.link_key.is_some() {
                    "Some([REDACTED])"
                } else {
                    "None"
                },
            )
            .finish()
    }
}

impl Drop for DeviceSnapshotEntry {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.link_key {
            k.zeroize();
        }
    }
}

/// Per-GPD persistent security key entry stored inside a [`CoordinatorSnapshot`].
#[derive(Clone, Eq)]
pub struct GpKeySnapshotEntry {
    pub app_id: u8,
    pub device_id: u64,
    pub endpoint: u8,
    pub key: [u8; 16],
    pub last_fc: Option<u32>,
    pub sec_key_type: u8,
}

impl PartialEq for GpKeySnapshotEntry {
    fn eq(&self, other: &Self) -> bool {
        self.app_id == other.app_id
            && self.device_id == other.device_id
            && self.endpoint == other.endpoint
            && self.last_fc == other.last_fc
            && self.sec_key_type == other.sec_key_type
            && bool::from(self.key.ct_eq(&other.key))
    }
}

impl fmt::Debug for GpKeySnapshotEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GpKeySnapshotEntry")
            .field("app_id", &self.app_id)
            .field("device_id", &self.device_id)
            .field("endpoint", &self.endpoint)
            .field("key", &"[REDACTED]")
            .field("last_fc", &self.last_fc)
            .field("sec_key_type", &self.sec_key_type)
            .finish()
    }
}

impl Drop for GpKeySnapshotEntry {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// Per-GPD persistent replay counter entry stored inside a [`CoordinatorSnapshot`]
/// (preserves replay protection across reboots for shared-NWK-key GPDs as well).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpReplaySnapshotEntry {
    pub app_id: u8,
    pub device_id: u64,
    pub endpoint: u8,
    pub last_fc: u32,
}

/// Per-destination primary source route persisted inside a [`CoordinatorSnapshot`]
/// so routers and multi-hop targets remain immediately routable after coordinator
/// soft-reset or reboot without triggering a `NWK_NO_ROUTE` route-discovery stall.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceRouteSnapshotEntry {
    pub dst_addr: u16,
    /// Relay hops in Zigbee NWK destination->coordinator order (empty for direct 1-hop routers).
    pub relays: Vec<u16>,
}

/// Full `#![no_std]` coordinator persistence snapshot for NV flash / database serialization.
#[derive(Clone, Eq)]
pub struct CoordinatorSnapshot {
    pub pan_id: u16,
    pub extended_pan_id: u64,
    pub ext_addr: u64,
    pub channel: u8,
    pub nwk_update_id: u8,
    pub network_key: [u8; 16],
    pub network_key_seq_num: u8,
    pub outgoing_nwk_fc: u32,
    pub tc_link_key: [u8; 16],
    pub outgoing_aps_fc: u32,
    pub devices: Vec<DeviceSnapshotEntry>,
    pub gp_keys: Vec<GpKeySnapshotEntry>,
    pub gp_replay: Vec<GpReplaySnapshotEntry>,
    pub source_routes: Vec<SourceRouteSnapshotEntry>,
}

impl PartialEq for CoordinatorSnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.pan_id == other.pan_id
            && self.extended_pan_id == other.extended_pan_id
            && self.ext_addr == other.ext_addr
            && self.channel == other.channel
            && self.nwk_update_id == other.nwk_update_id
            && bool::from(self.network_key.ct_eq(&other.network_key))
            && self.network_key_seq_num == other.network_key_seq_num
            && self.outgoing_nwk_fc == other.outgoing_nwk_fc
            && bool::from(self.tc_link_key.ct_eq(&other.tc_link_key))
            && self.outgoing_aps_fc == other.outgoing_aps_fc
            && self.devices == other.devices
            && self.gp_keys == other.gp_keys
            && self.gp_replay == other.gp_replay
            && self.source_routes == other.source_routes
    }
}

impl fmt::Debug for CoordinatorSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoordinatorSnapshot")
            .field("pan_id", &self.pan_id)
            .field("extended_pan_id", &self.extended_pan_id)
            .field("ext_addr", &self.ext_addr)
            .field("channel", &self.channel)
            .field("nwk_update_id", &self.nwk_update_id)
            .field("network_key", &"[REDACTED]")
            .field("network_key_seq_num", &self.network_key_seq_num)
            .field("outgoing_nwk_fc", &self.outgoing_nwk_fc)
            .field("tc_link_key", &"[REDACTED]")
            .field("outgoing_aps_fc", &self.outgoing_aps_fc)
            .field("devices", &self.devices)
            .field("gp_keys", &self.gp_keys)
            .field("gp_replay", &self.gp_replay)
            .field("source_routes", &self.source_routes)
            .finish()
    }
}

impl Drop for CoordinatorSnapshot {
    fn drop(&mut self) {
        self.network_key.zeroize();
        self.tc_link_key.zeroize();
    }
}

/// Return `true` if `(dst_addr, relays)` is a structurally valid Zigbee source route:
/// non-coordinator unicast destination (`0x0001..=0xFFF7`), at most [`crate::nwk::MAX_SOURCE_ROUTE_HOPS`]
/// relays, and every relay hop is a unique non-coordinator unicast address distinct from `dst_addr`.
pub(crate) fn is_valid_source_route(dst_addr: u16, relays: &[u16]) -> bool {
    if dst_addr == 0x0000 || dst_addr >= 0xFFF8 || relays.len() > crate::nwk::MAX_SOURCE_ROUTE_HOPS
    {
        return false;
    }
    for (i, &hop) in relays.iter().enumerate() {
        if hop == 0x0000 || hop >= 0xFFF8 || hop == dst_addr || relays[..i].contains(&hop) {
            return false;
        }
    }
    true
}

/// Compute the exact encoded byte length of `snap` before writing, preventing buffer overflows
/// at any device count.
pub fn snapshot_encoded_len(snap: &CoordinatorSnapshot) -> usize {
    // Fixed scalar TLVs:
    // PAN_ID(2) + EPAN_ID(8) + EXT_ADDR(8) + CHANNEL(1) + NWK_UPDATE_ID(1)
    // + NWK_KEY(16) + NWK_KEY_SEQ(1) + OUT_NWK_FC(4) + TC_LINK_KEY(16) + OUT_APS_FC(4)
    // = 10 TLVs * 3B header + 61B values = 91 bytes.
    const FIXED_TLVS_LEN: usize = 10 * TLV_HEADER_LEN + (2 + 8 + 8 + 1 + 1 + 16 + 1 + 4 + 16 + 4);
    let mut total = SNAPSHOT_HEADER_LEN + FIXED_TLVS_LEN;
    for dev in &snap.devices {
        // ieee(8) + short(2) + in_nwk_fc(4) + in_aps_fc(4) + has_key(1) [+ link_key(16)] + meta_flags(1) + ed_timeout_idx(1)
        let val_len = if dev.link_key.is_some() { 37 } else { 21 };
        total += TLV_HEADER_LEN + val_len;
    }
    // app_id(1) + device_id(8) + key(16) [+ last_fc(4)]
    // [+ endpoint(1) if non-zero or sec_key_type != 0] [+ sec_key_type(1) if non-zero]
    // = 25/26/27/29/30/31 B.
    for gp in &snap.gp_keys {
        let base = if gp.last_fc.is_some() { 29 } else { 25 };
        let val_len = if gp.sec_key_type != 0 {
            base + 2
        } else {
            base + usize::from(gp.endpoint != 0)
        };
        total += TLV_HEADER_LEN + val_len;
    }
    // app_id(1) + device_id(8) + last_fc(4) [+ endpoint(1) if non-zero] = 13 or 14 B.
    for entry in &snap.gp_replay {
        let val_len = 13 + usize::from(entry.endpoint != 0);
        total += TLV_HEADER_LEN + val_len;
    }
    // dst_addr(2) + relay_count(1) + relays(2 * relay_count).
    for sr in snap.source_routes.iter().take(MAX_SNAPSHOT_SOURCE_ROUTES) {
        if is_valid_source_route(sr.dst_addr, &sr.relays) {
            total += TLV_HEADER_LEN + 3 + sr.relays.len() * 2;
        }
    }
    // Trailing CRC-32 integrity TLV: tag(1) + len(2) + crc32(4).
    total += TLV_HEADER_LEN + 4;
    total
}

fn write_tlv(out: &mut [u8], pos: &mut usize, tag: u8, value: &[u8]) {
    out[*pos] = tag;
    out[*pos + 1..*pos + 3].copy_from_slice(&(value.len() as u16).to_le_bytes());
    *pos += 3;
    out[*pos..*pos + value.len()].copy_from_slice(value);
    *pos += value.len();
}

/// Encode `snap` into a caller-supplied buffer `out` using versioned TLV framing.
///
/// Pre-computes the exact required length via [`snapshot_encoded_len`] and returns
/// [`NvError::BufferTooSmall`] without partial writes if `out.len() < needed`.
pub fn encode_snapshot_into(snap: &CoordinatorSnapshot, out: &mut [u8]) -> Result<usize, NvError> {
    let needed = snapshot_encoded_len(snap);
    encode_snapshot_into_precomputed(snap, needed, out)
}

#[cold]
fn encode_snapshot_into_precomputed(
    snap: &CoordinatorSnapshot,
    needed: usize,
    out: &mut [u8],
) -> Result<usize, NvError> {
    if out.len() < needed {
        return Err(NvError::BufferTooSmall {
            needed,
            available: out.len(),
        });
    }
    let payload_len = needed - SNAPSHOT_HEADER_LEN;
    let payload_len_u32 = u32::try_from(payload_len).map_err(|_| NvError::StorageFull)?;

    out[0..4].copy_from_slice(&SNAPSHOT_MAGIC);
    out[4..6].copy_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    out[6..10].copy_from_slice(&payload_len_u32.to_le_bytes());

    let mut pos = SNAPSHOT_HEADER_LEN;
    write_tlv(out, &mut pos, TAG_PAN_ID, &snap.pan_id.to_le_bytes());
    write_tlv(
        out,
        &mut pos,
        TAG_EXTENDED_PAN_ID,
        &snap.extended_pan_id.to_le_bytes(),
    );
    write_tlv(out, &mut pos, TAG_EXT_ADDR, &snap.ext_addr.to_le_bytes());
    write_tlv(out, &mut pos, TAG_CHANNEL, &[snap.channel]);
    write_tlv(out, &mut pos, TAG_NWK_UPDATE_ID, &[snap.nwk_update_id]);
    write_tlv(out, &mut pos, TAG_NWK_KEY, &snap.network_key);
    write_tlv(out, &mut pos, TAG_NWK_KEY_SEQ, &[snap.network_key_seq_num]);
    write_tlv(
        out,
        &mut pos,
        TAG_OUTGOING_NWK_FC,
        &snap.outgoing_nwk_fc.to_le_bytes(),
    );
    write_tlv(out, &mut pos, TAG_TC_LINK_KEY, &snap.tc_link_key);
    write_tlv(
        out,
        &mut pos,
        TAG_OUTGOING_APS_FC,
        &snap.outgoing_aps_fc.to_le_bytes(),
    );

    for dev in &snap.devices {
        let val_len: usize = if dev.link_key.is_some() { 37 } else { 21 };
        let entry_len = TLV_HEADER_LEN + val_len;
        let dst = &mut out[pos..pos + entry_len];
        dst[0] = TAG_DEVICE_ENTRY;
        dst[1..3].copy_from_slice(&(val_len as u16).to_le_bytes());
        let body = &mut dst[TLV_HEADER_LEN..];
        body[0..8].copy_from_slice(&dev.ieee_addr.to_le_bytes());
        body[8..10].copy_from_slice(&dev.short_addr.to_le_bytes());
        body[10..14].copy_from_slice(&dev.incoming_nwk_fc.to_le_bytes());
        body[14..18].copy_from_slice(&dev.incoming_aps_fc.to_le_bytes());
        let mut meta_flags = 0u8;
        if dev.has_nwk_fc {
            meta_flags |= DEV_META_HAS_NWK_FC;
        }
        if dev.has_aps_fc {
            meta_flags |= DEV_META_HAS_APS_FC;
        }
        if dev.is_end_device {
            meta_flags |= DEV_META_IS_END_DEVICE;
        }
        if dev.rx_on_when_idle {
            meta_flags |= DEV_META_RX_ON_WHEN_IDLE;
        }
        let ed_timeout_raw = if let Some(idx) = dev.end_device_timeout_idx {
            meta_flags |= DEV_META_HAS_ED_TIMEOUT;
            idx
        } else {
            0
        };
        if let Some(ref key) = dev.link_key {
            body[18] = 1;
            body[19..35].copy_from_slice(key);
            body[35] = meta_flags;
            body[36] = ed_timeout_raw;
        } else {
            body[18] = 0;
            body[19] = meta_flags;
            body[20] = ed_timeout_raw;
        }
        pos += entry_len;
    }
    for gp in &snap.gp_keys {
        let base: usize = if gp.last_fc.is_some() { 29 } else { 25 };
        let val_len: usize = if gp.sec_key_type != 0 {
            base + 2
        } else {
            base + usize::from(gp.endpoint != 0)
        };
        let entry_len = TLV_HEADER_LEN + val_len;
        let dst = &mut out[pos..pos + entry_len];
        dst[0] = TAG_GP_KEY;
        dst[1..3].copy_from_slice(&(val_len as u16).to_le_bytes());
        let body = &mut dst[TLV_HEADER_LEN..];
        body[0] = gp.app_id;
        body[1..9].copy_from_slice(&gp.device_id.to_le_bytes());
        body[9..25].copy_from_slice(&gp.key);
        let tail_start = if let Some(fc) = gp.last_fc {
            body[25..29].copy_from_slice(&fc.to_le_bytes());
            29
        } else {
            25
        };
        if gp.sec_key_type != 0 {
            body[tail_start] = gp.endpoint;
            body[tail_start + 1] = gp.sec_key_type;
        } else if gp.endpoint != 0 {
            body[tail_start] = gp.endpoint;
        }
        pos += entry_len;
    }
    for entry in &snap.gp_replay {
        let val_len: usize = 13 + usize::from(entry.endpoint != 0);
        let entry_len = TLV_HEADER_LEN + val_len;
        let dst = &mut out[pos..pos + entry_len];
        dst[0] = TAG_GP_REPLAY;
        dst[1..3].copy_from_slice(&(val_len as u16).to_le_bytes());
        let body = &mut dst[TLV_HEADER_LEN..];
        body[0] = entry.app_id;
        body[1..9].copy_from_slice(&entry.device_id.to_le_bytes());
        body[9..13].copy_from_slice(&entry.last_fc.to_le_bytes());
        if entry.endpoint != 0 {
            body[13] = entry.endpoint;
        }
        pos += entry_len;
    }
    for sr in snap.source_routes.iter().take(MAX_SNAPSHOT_SOURCE_ROUTES) {
        if !is_valid_source_route(sr.dst_addr, &sr.relays) {
            continue;
        }
        let val_len = 3 + sr.relays.len() * 2;
        let entry_len = TLV_HEADER_LEN + val_len;
        let dst = &mut out[pos..pos + entry_len];
        dst[0] = TAG_SOURCE_ROUTE;
        dst[1..3].copy_from_slice(&(val_len as u16).to_le_bytes());
        let body = &mut dst[TLV_HEADER_LEN..];
        body[0..2].copy_from_slice(&sr.dst_addr.to_le_bytes());
        body[2] = sr.relays.len() as u8;
        for (i, &hop) in sr.relays.iter().enumerate() {
            let off = 3 + i * 2;
            body[off..off + 2].copy_from_slice(&hop.to_le_bytes());
        }
        pos += entry_len;
    }
    let crc = crc32_ieee(&out[..pos]);
    write_tlv(out, &mut pos, TAG_CRC32, &crc.to_le_bytes());
    debug_assert_eq!(pos, needed);
    Ok(pos)
}

/// Encode `snap` into a newly allocated, exact-sized versioned TLV `Vec<u8>`.
pub fn encode_snapshot(snap: &CoordinatorSnapshot) -> Vec<u8> {
    let needed = snapshot_encoded_len(snap);
    let mut out = vec![0u8; needed];
    let written = encode_snapshot_into_precomputed(snap, needed, &mut out).unwrap_or(0);
    out.truncate(written);
    out
}

/// Decode a versioned TLV [`CoordinatorSnapshot`] from `bytes`.
///
/// Unknown TLV tags are skipped for forward compatibility; malformed headers, unsupported
/// versions, truncated payloads, or missing required fields return [`NvError::BackendError`].
pub fn decode_snapshot(bytes: &[u8]) -> Result<CoordinatorSnapshot, NvError> {
    if bytes.len() < SNAPSHOT_HEADER_LEN {
        return Err(NvError::BackendError);
    }
    if bytes[0..4] != SNAPSHOT_MAGIC {
        return Err(NvError::BackendError);
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version == 0 || version > SNAPSHOT_VERSION {
        return Err(NvError::BackendError);
    }
    let payload_len = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    let end = SNAPSHOT_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(NvError::BackendError)?;
    if bytes.len() != end {
        return Err(NvError::BackendError);
    }

    let mut pan_id: Option<u16> = None;
    let mut extended_pan_id: Option<u64> = None;
    let mut ext_addr: Option<u64> = None;
    let mut channel: Option<u8> = None;
    let mut nwk_update_id: u8 = 0;
    let mut network_key: Option<Zeroizing<[u8; 16]>> = None;
    let mut network_key_seq_num: u8 = 0;
    let mut outgoing_nwk_fc: Option<u32> = None;
    let mut tc_link_key: Option<Zeroizing<[u8; 16]>> = None;
    let mut outgoing_aps_fc: Option<u32> = None;
    // Pre-scan TLV headers to validate framing + trailing CRC-32 and count device & GP entries
    // before allocating so corrupt blobs allocate 0 bytes and neither Vec reallocates
    // (which would copy unzeroized keys into freed heap buffers).
    let mut est_devs = 0usize;
    let mut est_gp_keys = 0usize;
    let mut est_gp_replay = 0usize;
    let mut est_source_routes = 0usize;
    let mut saw_crc32 = false;
    let mut scan = SNAPSHOT_HEADER_LEN;
    while scan < end {
        let tlv_start = scan;
        if end - scan < TLV_HEADER_LEN {
            return Err(NvError::BackendError);
        }
        let tag = bytes[scan];
        let len = u16::from_le_bytes([bytes[scan + 1], bytes[scan + 2]]) as usize;
        scan += TLV_HEADER_LEN;
        if end - scan < len {
            return Err(NvError::BackendError);
        }
        if tag == TAG_DEVICE_ENTRY && len >= 19 && est_devs < MAX_SNAPSHOT_DEVICES {
            est_devs += 1;
        } else if tag == TAG_GP_KEY && est_gp_keys < MAX_SNAPSHOT_GP_KEYS {
            est_gp_keys += 1;
        } else if tag == TAG_GP_REPLAY && est_gp_replay < MAX_SNAPSHOT_GP_REPLAY {
            est_gp_replay += 1;
        } else if tag == TAG_SOURCE_ROUTE
            && len >= 3
            && est_source_routes < MAX_SNAPSHOT_SOURCE_ROUTES
        {
            est_source_routes += 1;
        } else if tag == TAG_CRC32 {
            if len != 4 || saw_crc32 || scan + len != end {
                return Err(NvError::BackendError);
            }
            let val = &bytes[scan..scan + 4];
            let stored_crc = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
            let computed_crc = crc32_ieee(&bytes[..tlv_start]);
            if stored_crc != computed_crc {
                return Err(NvError::BackendError);
            }
            saw_crc32 = true;
        }
        scan += len;
    }
    if version >= 2 && !saw_crc32 {
        return Err(NvError::BackendError);
    }
    let mut devices = Vec::with_capacity(est_devs);
    let mut gp_keys = Vec::with_capacity(est_gp_keys);
    let mut gp_replay = Vec::with_capacity(est_gp_replay);
    let mut source_routes = Vec::with_capacity(est_source_routes);

    let mut pos = SNAPSHOT_HEADER_LEN;
    while pos < end {
        if end - pos < TLV_HEADER_LEN {
            return Err(NvError::BackendError);
        }
        let tag = bytes[pos];
        let len = u16::from_le_bytes([bytes[pos + 1], bytes[pos + 2]]) as usize;
        pos += TLV_HEADER_LEN;
        if end - pos < len {
            return Err(NvError::BackendError);
        }
        let val = &bytes[pos..pos + len];
        pos += len;

        match tag {
            TAG_PAN_ID if len == 2 => {
                pan_id = Some(u16::from_le_bytes([val[0], val[1]]));
            }
            TAG_EXTENDED_PAN_ID if len == 8 => {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(val);
                extended_pan_id = Some(u64::from_le_bytes(raw));
            }
            TAG_EXT_ADDR if len == 8 => {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(val);
                ext_addr = Some(u64::from_le_bytes(raw));
            }
            TAG_CHANNEL if len == 1 => {
                channel = Some(val[0]);
            }
            TAG_NWK_UPDATE_ID if len == 1 => {
                nwk_update_id = val[0];
            }
            TAG_NWK_KEY if len == 16 => {
                let mut k = Zeroizing::new([0u8; 16]);
                k.copy_from_slice(val);
                network_key = Some(k);
            }
            TAG_NWK_KEY_SEQ if len == 1 => {
                network_key_seq_num = val[0];
            }
            TAG_OUTGOING_NWK_FC if len == 4 => {
                outgoing_nwk_fc = Some(u32::from_le_bytes([val[0], val[1], val[2], val[3]]));
            }
            TAG_TC_LINK_KEY if len == 16 => {
                let mut k = Zeroizing::new([0u8; 16]);
                k.copy_from_slice(val);
                tc_link_key = Some(k);
            }
            TAG_OUTGOING_APS_FC if len == 4 => {
                outgoing_aps_fc = Some(u32::from_le_bytes([val[0], val[1], val[2], val[3]]));
            }
            TAG_DEVICE_ENTRY => {
                if len < 19 {
                    return Err(NvError::BackendError);
                }
                let mut ieee = [0u8; 8];
                ieee.copy_from_slice(&val[0..8]);
                let short_addr = u16::from_le_bytes([val[8], val[9]]);
                let incoming_nwk_fc = u32::from_le_bytes([val[10], val[11], val[12], val[13]]);
                let incoming_aps_fc = u32::from_le_bytes([val[14], val[15], val[16], val[17]]);
                let (link_key, base_len) = match val[18] {
                    0 => (None, 19usize),
                    1 => {
                        if len < 35 {
                            return Err(NvError::BackendError);
                        }
                        let mut k = Zeroizing::new([0u8; 16]);
                        k.copy_from_slice(&val[19..35]);
                        (Some(k), 35usize)
                    }
                    _ => return Err(NvError::BackendError),
                };
                if len == base_len + 1 {
                    return Err(NvError::BackendError);
                }
                let (
                    has_nwk_fc,
                    has_aps_fc,
                    is_end_device,
                    rx_on_when_idle,
                    end_device_timeout_idx,
                ) = if len >= base_len + 2 {
                    let meta_flags = val[base_len];
                    let ed_timeout_raw = val[base_len + 1];
                    (
                        (meta_flags & DEV_META_HAS_NWK_FC) != 0,
                        (meta_flags & DEV_META_HAS_APS_FC) != 0,
                        (meta_flags & DEV_META_IS_END_DEVICE) != 0,
                        (meta_flags & DEV_META_RX_ON_WHEN_IDLE) != 0,
                        ((meta_flags & DEV_META_HAS_ED_TIMEOUT) != 0).then_some(ed_timeout_raw),
                    )
                } else {
                    (incoming_nwk_fc > 0, incoming_aps_fc > 0, false, true, None)
                };
                if devices.len() < MAX_SNAPSHOT_DEVICES {
                    devices.push(DeviceSnapshotEntry {
                        ieee_addr: u64::from_le_bytes(ieee),
                        short_addr,
                        incoming_nwk_fc,
                        incoming_aps_fc,
                        link_key: link_key.as_deref().copied(),
                        has_nwk_fc,
                        has_aps_fc,
                        is_end_device,
                        rx_on_when_idle,
                        end_device_timeout_idx,
                    });
                }
            }
            TAG_GP_KEY if matches!(len, 25 | 26 | 27 | 29 | 30 | 31) => {
                if gp_keys.len() < MAX_SNAPSHOT_GP_KEYS {
                    let app_id = val[0];
                    let mut dev_id = [0u8; 8];
                    dev_id.copy_from_slice(&val[1..9]);
                    let mut key = [0u8; 16];
                    key.copy_from_slice(&val[9..25]);
                    let (last_fc, endpoint, sec_key_type) = match len {
                        25 => (None, 0, 0),
                        26 => (None, val[25], 0),
                        27 => (None, val[25], val[26]),
                        29 => (
                            Some(u32::from_le_bytes([val[25], val[26], val[27], val[28]])),
                            0,
                            0,
                        ),
                        30 => (
                            Some(u32::from_le_bytes([val[25], val[26], val[27], val[28]])),
                            val[29],
                            0,
                        ),
                        31 => (
                            Some(u32::from_le_bytes([val[25], val[26], val[27], val[28]])),
                            val[29],
                            val[30],
                        ),
                        _ => return Err(NvError::BackendError),
                    };
                    gp_keys.push(GpKeySnapshotEntry {
                        app_id,
                        device_id: u64::from_le_bytes(dev_id),
                        endpoint,
                        key,
                        last_fc,
                        sec_key_type,
                    });
                }
            }
            TAG_GP_REPLAY if matches!(len, 13 | 14) => {
                if gp_replay.len() < MAX_SNAPSHOT_GP_REPLAY {
                    let app_id = val[0];
                    let mut dev_id = [0u8; 8];
                    dev_id.copy_from_slice(&val[1..9]);
                    let last_fc = u32::from_le_bytes([val[9], val[10], val[11], val[12]]);
                    let endpoint = if len == 14 { val[13] } else { 0 };
                    gp_replay.push(GpReplaySnapshotEntry {
                        app_id,
                        device_id: u64::from_le_bytes(dev_id),
                        endpoint,
                        last_fc,
                    });
                }
            }
            TAG_SOURCE_ROUTE => {
                if len < 3 {
                    return Err(NvError::BackendError);
                }
                let dst_addr = u16::from_le_bytes([val[0], val[1]]);
                let relay_count = usize::from(val[2]);
                if relay_count > crate::nwk::MAX_SOURCE_ROUTE_HOPS || len != 3 + relay_count * 2 {
                    return Err(NvError::BackendError);
                }
                let mut relays_buf = [0u16; crate::nwk::MAX_SOURCE_ROUTE_HOPS];
                for (i, slot) in relays_buf[..relay_count].iter_mut().enumerate() {
                    let off = 3 + i * 2;
                    *slot = u16::from_le_bytes([val[off], val[off + 1]]);
                }
                let relays_slice = &relays_buf[..relay_count];
                if !is_valid_source_route(dst_addr, relays_slice) {
                    return Err(NvError::BackendError);
                }
                if source_routes.len() < MAX_SNAPSHOT_SOURCE_ROUTES {
                    source_routes.push(SourceRouteSnapshotEntry {
                        dst_addr,
                        relays: relays_slice.to_vec(),
                    });
                }
            }
            TAG_CRC32 if len == 4 => {
                // Already validated in pre-scan before allocation.
            }
            // Reject known scalar/fixed-size tags with wrong lengths; skip unknown future tags.
            TAG_PAN_ID | TAG_EXTENDED_PAN_ID | TAG_EXT_ADDR | TAG_CHANNEL | TAG_NWK_UPDATE_ID
            | TAG_NWK_KEY | TAG_NWK_KEY_SEQ | TAG_OUTGOING_NWK_FC | TAG_TC_LINK_KEY
            | TAG_OUTGOING_APS_FC | TAG_GP_KEY | TAG_GP_REPLAY | TAG_CRC32 => {
                return Err(NvError::BackendError)
            }
            _ => {}
        }
    }

    let pan_id = pan_id.ok_or(NvError::BackendError)?;
    let channel = channel.ok_or(NvError::BackendError)?;
    if pan_id == 0xFFFF || !matches!(channel, 11..=26) {
        return Err(NvError::BackendError);
    }

    Ok(CoordinatorSnapshot {
        pan_id,
        extended_pan_id: extended_pan_id.ok_or(NvError::BackendError)?,
        ext_addr: ext_addr.ok_or(NvError::BackendError)?,
        channel,
        nwk_update_id,
        network_key: *network_key.ok_or(NvError::BackendError)?,
        network_key_seq_num,
        outgoing_nwk_fc: outgoing_nwk_fc.ok_or(NvError::BackendError)?,
        tc_link_key: *tc_link_key.ok_or(NvError::BackendError)?,
        outgoing_aps_fc: outgoing_aps_fc.ok_or(NvError::BackendError)?,
        devices,
        gp_keys,
        gp_replay,
        source_routes,
    })
}

/// Fixed byte overhead of a v2 snapshot: 10-byte header + 10 scalar TLVs (91 B) + trailing CRC-32 TLV (7 B).
pub(crate) const SNAPSHOT_FIXED_OVERHEAD_LEN: usize = SNAPSHOT_HEADER_LEN
    + (10 * TLV_HEADER_LEN + (2 + 8 + 8 + 1 + 1 + 16 + 1 + 4 + 16 + 4))
    + (TLV_HEADER_LEN + 4);

/// Scalar coordinator fields of a [`CoordinatorSnapshot`], stack-allocated and zeroized on drop.
pub struct SnapshotScalars {
    pub pan_id: u16,
    pub extended_pan_id: u64,
    pub ext_addr: u64,
    pub channel: u8,
    pub nwk_update_id: u8,
    pub network_key: [u8; 16],
    pub network_key_seq_num: u8,
    pub outgoing_nwk_fc: u32,
    pub tc_link_key: [u8; 16],
    pub outgoing_aps_fc: u32,
}

impl fmt::Debug for SnapshotScalars {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnapshotScalars")
            .field("pan_id", &self.pan_id)
            .field("extended_pan_id", &self.extended_pan_id)
            .field("ext_addr", &self.ext_addr)
            .field("channel", &self.channel)
            .field("nwk_update_id", &self.nwk_update_id)
            .field("network_key", &"[REDACTED]")
            .field("network_key_seq_num", &self.network_key_seq_num)
            .field("outgoing_nwk_fc", &self.outgoing_nwk_fc)
            .field("tc_link_key", &"[REDACTED]")
            .field("outgoing_aps_fc", &self.outgoing_aps_fc)
            .finish()
    }
}

impl Drop for SnapshotScalars {
    fn drop(&mut self) {
        self.network_key.zeroize();
        self.tc_link_key.zeroize();
    }
}

/// Validate a serialized snapshot blob (header, TLV framing, and trailing IEEE 802.3 CRC-32)
/// and return its scalar coordinator fields with zero heap allocations.
pub fn decode_snapshot_scalars(bytes: &[u8]) -> Result<SnapshotScalars, NvError> {
    validate_snapshot_bytes(bytes)
}

#[inline]
pub(crate) const fn device_tlv_len(has_link_key: bool) -> usize {
    TLV_HEADER_LEN + if has_link_key { 37 } else { 21 }
}

#[inline]
pub(crate) const fn gp_key_tlv_len(gp: &GpKeySnapshotEntry) -> usize {
    let base = if gp.last_fc.is_some() { 29 } else { 25 };
    let val_len = if gp.sec_key_type != 0 {
        base + 2
    } else if gp.endpoint != 0 {
        base + 1
    } else {
        base
    };
    TLV_HEADER_LEN + val_len
}

#[inline]
pub(crate) const fn gp_replay_tlv_len(entry: &GpReplaySnapshotEntry) -> usize {
    TLV_HEADER_LEN + 13 + if entry.endpoint != 0 { 1 } else { 0 }
}

#[inline]
pub(crate) const fn source_route_tlv_len(relay_count: usize) -> usize {
    TLV_HEADER_LEN + 3 + relay_count * 2
}

/// Zero-allocation streaming encoder for `SNAPSHOT_VERSION = 2` binary TLV snapshots.
///
/// Emits the exact same byte stream as [`encode_snapshot`] (including trailing IEEE 802.3
/// `TAG_CRC32`) directly into `emit` using only small stack buffers.
pub(crate) struct SnapshotStreamWriter<F: FnMut(&[u8])> {
    emit: F,
    crc: Crc32Hasher,
    written: usize,
    expected_total_len: usize,
}

impl<F: FnMut(&[u8])> SnapshotStreamWriter<F> {
    /// Start a v2 snapshot stream with pre-computed `total_len` (including 10-byte header and
    /// trailing 7-byte `TAG_CRC32` TLV).
    pub(crate) fn new(total_len: usize, mut emit: F) -> Self {
        let payload_len = total_len.saturating_sub(SNAPSHOT_HEADER_LEN);
        let payload_len_u32 = u32::try_from(payload_len).unwrap_or(u32::MAX);
        let mut hdr = [0u8; SNAPSHOT_HEADER_LEN];
        hdr[0..4].copy_from_slice(&SNAPSHOT_MAGIC);
        hdr[4..6].copy_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        hdr[6..10].copy_from_slice(&payload_len_u32.to_le_bytes());
        let mut crc = Crc32Hasher::new();
        crc.update(&hdr);
        emit(&hdr);
        Self {
            emit,
            crc,
            written: SNAPSHOT_HEADER_LEN,
            expected_total_len: total_len,
        }
    }

    #[inline]
    fn emit_chunk(&mut self, chunk: &[u8]) {
        self.crc.update(chunk);
        (self.emit)(chunk);
        self.written += chunk.len();
    }

    fn write_tlv(&mut self, tag: u8, value: &[u8]) {
        let mut hdr = [0u8; TLV_HEADER_LEN];
        hdr[0] = tag;
        hdr[1..3].copy_from_slice(&(value.len() as u16).to_le_bytes());
        self.emit_chunk(&hdr);
        self.emit_chunk(value);
    }

    /// Emit the 10 fixed scalar TLVs in canonical order.
    pub(crate) fn write_scalars(&mut self, s: &SnapshotScalars) {
        self.write_tlv(TAG_PAN_ID, &s.pan_id.to_le_bytes());
        self.write_tlv(TAG_EXTENDED_PAN_ID, &s.extended_pan_id.to_le_bytes());
        self.write_tlv(TAG_EXT_ADDR, &s.ext_addr.to_le_bytes());
        self.write_tlv(TAG_CHANNEL, &[s.channel]);
        self.write_tlv(TAG_NWK_UPDATE_ID, &[s.nwk_update_id]);
        self.write_tlv(TAG_NWK_KEY, &s.network_key);
        self.write_tlv(TAG_NWK_KEY_SEQ, &[s.network_key_seq_num]);
        self.write_tlv(TAG_OUTGOING_NWK_FC, &s.outgoing_nwk_fc.to_le_bytes());
        self.write_tlv(TAG_TC_LINK_KEY, &s.tc_link_key);
        self.write_tlv(TAG_OUTGOING_APS_FC, &s.outgoing_aps_fc.to_le_bytes());
    }

    /// Emit one `TAG_DEVICE_ENTRY` TLV using a 40-byte stack buffer (zeroized if keyed).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn write_device(
        &mut self,
        ieee_addr: u64,
        short_addr: u16,
        incoming_nwk_fc: u32,
        incoming_aps_fc: u32,
        link_key: Option<&[u8; 16]>,
        has_nwk_fc: bool,
        has_aps_fc: bool,
        is_end_device: bool,
        rx_on_when_idle: bool,
        end_device_timeout_idx: Option<u8>,
    ) {
        let val_len: usize = if link_key.is_some() { 37 } else { 21 };
        let entry_len = TLV_HEADER_LEN + val_len;
        let mut buf = [0u8; TLV_HEADER_LEN + 37];
        buf[0] = TAG_DEVICE_ENTRY;
        buf[1..3].copy_from_slice(&(val_len as u16).to_le_bytes());
        let body = &mut buf[TLV_HEADER_LEN..entry_len];
        body[0..8].copy_from_slice(&ieee_addr.to_le_bytes());
        body[8..10].copy_from_slice(&short_addr.to_le_bytes());
        body[10..14].copy_from_slice(&incoming_nwk_fc.to_le_bytes());
        body[14..18].copy_from_slice(&incoming_aps_fc.to_le_bytes());
        let mut meta_flags = 0u8;
        if has_nwk_fc {
            meta_flags |= DEV_META_HAS_NWK_FC;
        }
        if has_aps_fc {
            meta_flags |= DEV_META_HAS_APS_FC;
        }
        if is_end_device {
            meta_flags |= DEV_META_IS_END_DEVICE;
        }
        if rx_on_when_idle {
            meta_flags |= DEV_META_RX_ON_WHEN_IDLE;
        }
        let ed_timeout_raw = if let Some(idx) = end_device_timeout_idx {
            meta_flags |= DEV_META_HAS_ED_TIMEOUT;
            idx
        } else {
            0
        };
        if let Some(key) = link_key {
            body[18] = 1;
            body[19..35].copy_from_slice(key);
            body[35] = meta_flags;
            body[36] = ed_timeout_raw;
        } else {
            body[18] = 0;
            body[19] = meta_flags;
            body[20] = ed_timeout_raw;
        }
        self.emit_chunk(&buf[..entry_len]);
        if link_key.is_some() {
            buf.zeroize();
        }
    }

    /// Emit one `TAG_GP_KEY` TLV using a 34-byte stack buffer (zeroized after emit).
    pub(crate) fn write_gp_key(&mut self, gp: &GpKeySnapshotEntry) {
        let entry_len = gp_key_tlv_len(gp);
        let val_len = entry_len - TLV_HEADER_LEN;
        let mut buf = [0u8; TLV_HEADER_LEN + 31];
        buf[0] = TAG_GP_KEY;
        buf[1..3].copy_from_slice(&(val_len as u16).to_le_bytes());
        let body = &mut buf[TLV_HEADER_LEN..entry_len];
        body[0] = gp.app_id;
        body[1..9].copy_from_slice(&gp.device_id.to_le_bytes());
        body[9..25].copy_from_slice(&gp.key);
        let tail_start = if let Some(fc) = gp.last_fc {
            body[25..29].copy_from_slice(&fc.to_le_bytes());
            29
        } else {
            25
        };
        if gp.sec_key_type != 0 {
            body[tail_start] = gp.endpoint;
            body[tail_start + 1] = gp.sec_key_type;
        } else if gp.endpoint != 0 {
            body[tail_start] = gp.endpoint;
        }
        self.emit_chunk(&buf[..entry_len]);
        buf.zeroize();
    }

    /// Emit one `TAG_GP_REPLAY` TLV using a 17-byte stack buffer.
    pub(crate) fn write_gp_replay(&mut self, entry: &GpReplaySnapshotEntry) {
        let entry_len = gp_replay_tlv_len(entry);
        let val_len = entry_len - TLV_HEADER_LEN;
        let mut buf = [0u8; TLV_HEADER_LEN + 14];
        buf[0] = TAG_GP_REPLAY;
        buf[1..3].copy_from_slice(&(val_len as u16).to_le_bytes());
        let body = &mut buf[TLV_HEADER_LEN..entry_len];
        body[0] = entry.app_id;
        body[1..9].copy_from_slice(&entry.device_id.to_le_bytes());
        body[9..13].copy_from_slice(&entry.last_fc.to_le_bytes());
        if entry.endpoint != 0 {
            body[13] = entry.endpoint;
        }
        self.emit_chunk(&buf[..entry_len]);
    }

    /// Emit one `TAG_SOURCE_ROUTE` TLV using a stack buffer (no-op if route is invalid).
    pub(crate) fn write_source_route(&mut self, dst_addr: u16, relays: &[u16]) {
        if !is_valid_source_route(dst_addr, relays) {
            return;
        }
        let val_len = 3 + relays.len() * 2;
        let entry_len = TLV_HEADER_LEN + val_len;
        let mut buf = [0u8; TLV_HEADER_LEN + 3 + crate::nwk::MAX_SOURCE_ROUTE_HOPS * 2];
        buf[0] = TAG_SOURCE_ROUTE;
        buf[1..3].copy_from_slice(&(val_len as u16).to_le_bytes());
        let body = &mut buf[TLV_HEADER_LEN..entry_len];
        body[0..2].copy_from_slice(&dst_addr.to_le_bytes());
        body[2] = relays.len() as u8;
        for (i, &hop) in relays.iter().enumerate() {
            let off = 3 + i * 2;
            body[off..off + 2].copy_from_slice(&hop.to_le_bytes());
        }
        self.emit_chunk(&buf[..entry_len]);
    }

    /// Finalize the IEEE 802.3 CRC-32 and emit the trailing `TAG_CRC32` TLV.
    pub(crate) fn finish(mut self) {
        let crc = self.crc.finalize();
        let mut tlv = [0u8; TLV_HEADER_LEN + 4];
        tlv[0] = TAG_CRC32;
        tlv[1..3].copy_from_slice(&4u16.to_le_bytes());
        tlv[3..7].copy_from_slice(&crc.to_le_bytes());
        (self.emit)(&tlv);
        self.written += tlv.len();
        debug_assert_eq!(self.written, self.expected_total_len);
    }
}

/// Validate a serialized snapshot blob and extract its scalar fields with zero heap allocations.
///
/// Performs the exact same header, TLV framing, per-tag structure, trailing CRC-32, and required
/// scalar checks as [`decode_snapshot`], so callers can reject corrupt blobs atomically before
/// mutating live coordinator state.
pub(crate) fn validate_snapshot_bytes(bytes: &[u8]) -> Result<SnapshotScalars, NvError> {
    if bytes.len() < SNAPSHOT_HEADER_LEN {
        return Err(NvError::BackendError);
    }
    if bytes[0..4] != SNAPSHOT_MAGIC {
        return Err(NvError::BackendError);
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version == 0 || version > SNAPSHOT_VERSION {
        return Err(NvError::BackendError);
    }
    let payload_len = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    let end = SNAPSHOT_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(NvError::BackendError)?;
    if bytes.len() != end {
        return Err(NvError::BackendError);
    }

    let mut pan_id: Option<u16> = None;
    let mut extended_pan_id: Option<u64> = None;
    let mut ext_addr: Option<u64> = None;
    let mut channel: Option<u8> = None;
    let mut nwk_update_id: u8 = 0;
    let mut network_key: Option<Zeroizing<[u8; 16]>> = None;
    let mut network_key_seq_num: u8 = 0;
    let mut outgoing_nwk_fc: Option<u32> = None;
    let mut tc_link_key: Option<Zeroizing<[u8; 16]>> = None;
    let mut outgoing_aps_fc: Option<u32> = None;
    let mut saw_crc32 = false;

    let mut pos = SNAPSHOT_HEADER_LEN;
    while pos < end {
        let tlv_start = pos;
        if end - pos < TLV_HEADER_LEN {
            return Err(NvError::BackendError);
        }
        let tag = bytes[pos];
        let len = u16::from_le_bytes([bytes[pos + 1], bytes[pos + 2]]) as usize;
        pos += TLV_HEADER_LEN;
        if end - pos < len {
            return Err(NvError::BackendError);
        }
        let val = &bytes[pos..pos + len];
        pos += len;

        match tag {
            TAG_PAN_ID if len == 2 => {
                pan_id = Some(u16::from_le_bytes([val[0], val[1]]));
            }
            TAG_EXTENDED_PAN_ID if len == 8 => {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(val);
                extended_pan_id = Some(u64::from_le_bytes(raw));
            }
            TAG_EXT_ADDR if len == 8 => {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(val);
                ext_addr = Some(u64::from_le_bytes(raw));
            }
            TAG_CHANNEL if len == 1 => {
                channel = Some(val[0]);
            }
            TAG_NWK_UPDATE_ID if len == 1 => {
                nwk_update_id = val[0];
            }
            TAG_NWK_KEY if len == 16 => {
                let mut k = Zeroizing::new([0u8; 16]);
                k.copy_from_slice(val);
                network_key = Some(k);
            }
            TAG_NWK_KEY_SEQ if len == 1 => {
                network_key_seq_num = val[0];
            }
            TAG_OUTGOING_NWK_FC if len == 4 => {
                outgoing_nwk_fc = Some(u32::from_le_bytes([val[0], val[1], val[2], val[3]]));
            }
            TAG_TC_LINK_KEY if len == 16 => {
                let mut k = Zeroizing::new([0u8; 16]);
                k.copy_from_slice(val);
                tc_link_key = Some(k);
            }
            TAG_OUTGOING_APS_FC if len == 4 => {
                outgoing_aps_fc = Some(u32::from_le_bytes([val[0], val[1], val[2], val[3]]));
            }
            TAG_DEVICE_ENTRY => {
                if len < 19 {
                    return Err(NvError::BackendError);
                }
                let base_len = match val[18] {
                    0 => 19usize,
                    1 => {
                        if len < 35 {
                            return Err(NvError::BackendError);
                        }
                        35usize
                    }
                    _ => return Err(NvError::BackendError),
                };
                if len == base_len + 1 {
                    return Err(NvError::BackendError);
                }
            }
            TAG_GP_KEY if matches!(len, 25 | 26 | 27 | 29 | 30 | 31) => {}
            TAG_GP_REPLAY if matches!(len, 13 | 14) => {}
            TAG_SOURCE_ROUTE => {
                if len < 3 {
                    return Err(NvError::BackendError);
                }
                let dst_addr = u16::from_le_bytes([val[0], val[1]]);
                let relay_count = usize::from(val[2]);
                if relay_count > crate::nwk::MAX_SOURCE_ROUTE_HOPS || len != 3 + relay_count * 2 {
                    return Err(NvError::BackendError);
                }
                let mut relays_buf = [0u16; crate::nwk::MAX_SOURCE_ROUTE_HOPS];
                for (i, slot) in relays_buf[..relay_count].iter_mut().enumerate() {
                    let off = 3 + i * 2;
                    *slot = u16::from_le_bytes([val[off], val[off + 1]]);
                }
                if !is_valid_source_route(dst_addr, &relays_buf[..relay_count]) {
                    return Err(NvError::BackendError);
                }
            }
            TAG_CRC32 => {
                if len != 4 || saw_crc32 || pos != end {
                    return Err(NvError::BackendError);
                }
                let stored_crc = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                let computed_crc = crc32_ieee(&bytes[..tlv_start]);
                if stored_crc != computed_crc {
                    return Err(NvError::BackendError);
                }
                saw_crc32 = true;
            }
            TAG_PAN_ID | TAG_EXTENDED_PAN_ID | TAG_EXT_ADDR | TAG_CHANNEL | TAG_NWK_UPDATE_ID
            | TAG_NWK_KEY | TAG_NWK_KEY_SEQ | TAG_OUTGOING_NWK_FC | TAG_TC_LINK_KEY
            | TAG_OUTGOING_APS_FC | TAG_GP_KEY | TAG_GP_REPLAY => {
                return Err(NvError::BackendError);
            }
            _ => {}
        }
    }

    if version >= 2 && !saw_crc32 {
        return Err(NvError::BackendError);
    }
    let pan_id = pan_id.ok_or(NvError::BackendError)?;
    let channel = channel.ok_or(NvError::BackendError)?;
    if pan_id == 0xFFFF || !matches!(channel, 11..=26) {
        return Err(NvError::BackendError);
    }

    Ok(SnapshotScalars {
        pan_id,
        extended_pan_id: extended_pan_id.ok_or(NvError::BackendError)?,
        ext_addr: ext_addr.ok_or(NvError::BackendError)?,
        channel,
        nwk_update_id,
        network_key: *network_key.ok_or(NvError::BackendError)?,
        network_key_seq_num,
        outgoing_nwk_fc: outgoing_nwk_fc.ok_or(NvError::BackendError)?,
        tc_link_key: *tc_link_key.ok_or(NvError::BackendError)?,
        outgoing_aps_fc: outgoing_aps_fc.ok_or(NvError::BackendError)?,
    })
}

/// Borrowed/stack-decoded variable-count TLV yielded by [`stream_snapshot_tlvs`].
pub(crate) enum SnapshotTlv<'a> {
    Device(&'a DeviceSnapshotEntry),
    GpKey(GpKeySnapshotEntry),
    GpReplay(GpReplaySnapshotEntry),
    SourceRoute { dst_addr: u16, relays: &'a [u16] },
}

/// Stream variable-count TLVs (devices, GP keys, GP replay counters, source routes) from a
/// blob previously validated by [`validate_snapshot_bytes`], allocating zero intermediate `Vec`s.
pub(crate) fn stream_snapshot_tlvs<F>(bytes: &[u8], mut on_tlv: F)
where
    F: FnMut(SnapshotTlv<'_>),
{
    let end = bytes.len();
    let mut pos = SNAPSHOT_HEADER_LEN;
    let mut dev_count = 0usize;
    let mut gp_key_count = 0usize;
    let mut gp_replay_count = 0usize;
    let mut sr_count = 0usize;

    while pos + TLV_HEADER_LEN <= end {
        let tag = bytes[pos];
        let len = u16::from_le_bytes([bytes[pos + 1], bytes[pos + 2]]) as usize;
        pos += TLV_HEADER_LEN;
        if end - pos < len {
            break;
        }
        let val = &bytes[pos..pos + len];
        pos += len;

        match tag {
            TAG_DEVICE_ENTRY if len >= 19 && dev_count < MAX_SNAPSHOT_DEVICES => {
                let mut ieee = [0u8; 8];
                ieee.copy_from_slice(&val[0..8]);
                let short_addr = u16::from_le_bytes([val[8], val[9]]);
                let incoming_nwk_fc = u32::from_le_bytes([val[10], val[11], val[12], val[13]]);
                let incoming_aps_fc = u32::from_le_bytes([val[14], val[15], val[16], val[17]]);
                let (link_key, base_len) = match val[18] {
                    0 => (None, 19usize),
                    1 if len >= 35 => {
                        let mut k = [0u8; 16];
                        k.copy_from_slice(&val[19..35]);
                        (Some(k), 35usize)
                    }
                    _ => continue,
                };
                let (
                    has_nwk_fc,
                    has_aps_fc,
                    is_end_device,
                    rx_on_when_idle,
                    end_device_timeout_idx,
                ) = if len >= base_len + 2 {
                    let meta_flags = val[base_len];
                    let ed_timeout_raw = val[base_len + 1];
                    (
                        (meta_flags & DEV_META_HAS_NWK_FC) != 0,
                        (meta_flags & DEV_META_HAS_APS_FC) != 0,
                        (meta_flags & DEV_META_IS_END_DEVICE) != 0,
                        (meta_flags & DEV_META_RX_ON_WHEN_IDLE) != 0,
                        ((meta_flags & DEV_META_HAS_ED_TIMEOUT) != 0).then_some(ed_timeout_raw),
                    )
                } else {
                    (incoming_nwk_fc > 0, incoming_aps_fc > 0, false, true, None)
                };
                let entry = DeviceSnapshotEntry {
                    ieee_addr: u64::from_le_bytes(ieee),
                    short_addr,
                    incoming_nwk_fc,
                    incoming_aps_fc,
                    link_key,
                    has_nwk_fc,
                    has_aps_fc,
                    is_end_device,
                    rx_on_when_idle,
                    end_device_timeout_idx,
                };
                on_tlv(SnapshotTlv::Device(&entry));
                dev_count += 1;
                // `entry` drops here and zeroizes `link_key`.
            }
            TAG_GP_KEY
                if matches!(len, 25 | 26 | 27 | 29 | 30 | 31)
                    && gp_key_count < MAX_SNAPSHOT_GP_KEYS =>
            {
                let app_id = val[0];
                let mut dev_id = [0u8; 8];
                dev_id.copy_from_slice(&val[1..9]);
                let mut key = [0u8; 16];
                key.copy_from_slice(&val[9..25]);
                let (last_fc, endpoint, sec_key_type) = match len {
                    25 => (None, 0, 0),
                    26 => (None, val[25], 0),
                    27 => (None, val[25], val[26]),
                    29 => (
                        Some(u32::from_le_bytes([val[25], val[26], val[27], val[28]])),
                        0,
                        0,
                    ),
                    30 => (
                        Some(u32::from_le_bytes([val[25], val[26], val[27], val[28]])),
                        val[29],
                        0,
                    ),
                    31 => (
                        Some(u32::from_le_bytes([val[25], val[26], val[27], val[28]])),
                        val[29],
                        val[30],
                    ),
                    _ => continue,
                };
                on_tlv(SnapshotTlv::GpKey(GpKeySnapshotEntry {
                    app_id,
                    device_id: u64::from_le_bytes(dev_id),
                    endpoint,
                    key,
                    last_fc,
                    sec_key_type,
                }));
                gp_key_count += 1;
            }
            TAG_GP_REPLAY if matches!(len, 13 | 14) && gp_replay_count < MAX_SNAPSHOT_GP_REPLAY => {
                let app_id = val[0];
                let mut dev_id = [0u8; 8];
                dev_id.copy_from_slice(&val[1..9]);
                let last_fc = u32::from_le_bytes([val[9], val[10], val[11], val[12]]);
                let endpoint = if len == 14 { val[13] } else { 0 };
                on_tlv(SnapshotTlv::GpReplay(GpReplaySnapshotEntry {
                    app_id,
                    device_id: u64::from_le_bytes(dev_id),
                    endpoint,
                    last_fc,
                }));
                gp_replay_count += 1;
            }
            TAG_SOURCE_ROUTE if len >= 3 && sr_count < MAX_SNAPSHOT_SOURCE_ROUTES => {
                let dst_addr = u16::from_le_bytes([val[0], val[1]]);
                let relay_count = usize::from(val[2]);
                if relay_count <= crate::nwk::MAX_SOURCE_ROUTE_HOPS && len == 3 + relay_count * 2 {
                    let mut relays_buf = [0u16; crate::nwk::MAX_SOURCE_ROUTE_HOPS];
                    for (i, slot) in relays_buf[..relay_count].iter_mut().enumerate() {
                        let off = 3 + i * 2;
                        *slot = u16::from_le_bytes([val[off], val[off + 1]]);
                    }
                    let relays_slice = &relays_buf[..relay_count];
                    if is_valid_source_route(dst_addr, relays_slice) {
                        on_tlv(SnapshotTlv::SourceRoute {
                            dst_addr,
                            relays: relays_slice,
                        });
                        sr_count += 1;
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn mem_nv_store_roundtrip_errors_and_delete() {
        let mut store = MemNvStore::new();
        assert_eq!(store.entry_count(), 0);
        assert_eq!(store.len("nwk_key"), Ok(None));
        assert_eq!(store.is_empty("nwk_key"), Ok(true));
        assert_eq!(
            store.read("nwk_key", &mut [0u8; 16]),
            Err(NvError::NotFound)
        );
        assert_eq!(store.read_vec("nwk_key"), Err(NvError::NotFound));
        assert_eq!(store.delete("nwk_key"), Ok(false));

        // Invalid empty key
        assert_eq!(store.write("", &[1]), Err(NvError::InvalidKey));
        assert_eq!(store.read("", &mut [0u8; 4]), Err(NvError::InvalidKey));
        assert_eq!(store.len(""), Err(NvError::InvalidKey));
        assert_eq!(store.delete(""), Err(NvError::InvalidKey));

        // Write and read back
        let key_bytes = [0xAAu8; 16];
        store.write("nwk_key", &key_bytes).unwrap();
        assert_eq!(store.entry_count(), 1);
        assert_eq!(store.len("nwk_key"), Ok(Some(16)));
        assert_eq!(store.is_empty("nwk_key"), Ok(false));
        assert_eq!(
            store.read("nwk_key", &mut [0u8; 8]),
            Err(NvError::BufferTooSmall {
                needed: 16,
                available: 8
            })
        );
        let mut out = [0u8; 32];
        assert_eq!(store.read("nwk_key", &mut out), Ok(16));
        assert_eq!(&out[..16], &key_bytes);
        assert_eq!(store.read_vec("nwk_key").unwrap(), key_bytes);

        // Overwrite & delete
        store.write("nwk_key", &[1, 2, 3]).unwrap();
        assert_eq!(store.read_vec("nwk_key").unwrap(), [1, 2, 3]);
        assert_eq!(store.delete("nwk_key"), Ok(true));
        assert_eq!(store.entry_count(), 0);

        // Display + core::error::Error
        assert!(!NvError::NotFound.to_string().is_empty());
        assert!(!NvError::StorageFull.to_string().is_empty());
        assert!(!NvError::BackendError.to_string().is_empty());
    }

    #[test]
    fn mem_nv_store_debug_redacts_secrets_and_clear_empties() {
        let mut store = MemNvStore::new();
        store
            .write("secret_nwk_key", b"SUPER_SECRET_KEY_BYTES")
            .unwrap();
        let dbg = alloc::format!("{store:?}");
        assert!(dbg.contains("entry_count: 1"));
        assert!(!dbg.contains("secret_nwk_key"));
        assert!(!dbg.contains("SUPER_SECRET"));
        store.clear();
        assert_eq!(store.entry_count(), 0);
        assert_eq!(store.len("secret_nwk_key"), Ok(None));
    }

    #[test]
    fn round5_gp_keys_snapshot_tlv_roundtrip_redaction_and_cap() {
        let gp_entries = vec![
            GpKeySnapshotEntry {
                app_id: 0,
                device_id: 0x0102_0304,
                endpoint: 0,
                key: [0x11; 16],
                last_fc: None,
                sec_key_type: 0,
            },
            GpKeySnapshotEntry {
                app_id: 2,
                device_id: 0x0015_8D00_0102_0304,
                endpoint: 2,
                key: [0x22; 16],
                last_fc: Some(0xDEAD_BEEF),
                sec_key_type: 7,
            },
        ];
        // Debug redacts key bytes.
        let dbg = alloc::format!("{:?}", gp_entries[0]);
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("17, 17"));

        let snap = CoordinatorSnapshot {
            pan_id: 0x1A62,
            extended_pan_id: 0x0012_4B00_14A5_0001,
            ext_addr: 0x0012_4B00_14A5_0001,
            channel: 15,
            nwk_update_id: 1,
            network_key: [0xAA; 16],
            network_key_seq_num: 0,
            outgoing_nwk_fc: 100,
            tc_link_key: [0xBB; 16],
            outgoing_aps_fc: 200,
            devices: Vec::new(),
            gp_keys: gp_entries.clone(),
            gp_replay: Vec::new(),
            source_routes: Vec::new(),
        };
        let encoded = encode_snapshot(&snap);
        assert_eq!(encoded.len(), snapshot_encoded_len(&snap));
        let decoded = decode_snapshot(&encoded).unwrap();
        assert_eq!(decoded, snap);
        assert_eq!(decoded.gp_keys, gp_entries);
        assert_eq!(decoded.gp_keys[0].last_fc, None);
        assert_eq!(decoded.gp_keys[1].last_fc, Some(0xDEAD_BEEF));

        // Cap at MAX_SNAPSHOT_GP_KEYS (32) when decoding more than 32 entries.
        let mut many_snap = snap.clone();
        many_snap.gp_keys = (0..36u64)
            .map(|i| GpKeySnapshotEntry {
                app_id: 0,
                device_id: 0x1000 + i,
                endpoint: 0,
                key: [i as u8; 16],
                last_fc: Some(100 + i as u32),
                sec_key_type: 0,
            })
            .collect();
        let many_blob = encode_snapshot(&many_snap);
        let decoded_many = decode_snapshot(&many_blob).unwrap();
        assert_eq!(decoded_many.gp_keys.len(), MAX_SNAPSHOT_GP_KEYS);
        assert_eq!(decoded_many.gp_keys[0].device_id, 0x1000);
        assert_eq!(decoded_many.gp_keys[31].device_id, 0x1000 + 31);

        // Wrong-length TAG_GP_KEY (24 bytes instead of 25) is rejected.
        let mut bad_snap = snap;
        bad_snap.gp_keys.clear();
        let mut bad_blob = encode_snapshot(&bad_snap);
        let orig_payload_len =
            u32::from_le_bytes([bad_blob[6], bad_blob[7], bad_blob[8], bad_blob[9]]);
        let new_payload_len = orig_payload_len + (TLV_HEADER_LEN + 24) as u32;
        bad_blob[6..10].copy_from_slice(&new_payload_len.to_le_bytes());
        bad_blob.push(TAG_GP_KEY);
        bad_blob.extend_from_slice(&24u16.to_le_bytes());
        bad_blob.extend_from_slice(&[0u8; 24]);
        assert_eq!(decode_snapshot(&bad_blob), Err(NvError::BackendError));
    }

    #[test]
    fn round9_decode_snapshot_prescan_gates_undersized_device_entry() {
        let snap = CoordinatorSnapshot {
            pan_id: 0x1A62,
            extended_pan_id: 0x0012_4B00_14A5_0001,
            ext_addr: 0x0012_4B00_14A5_0001,
            channel: 15,
            nwk_update_id: 1,
            network_key: [0xAA; 16],
            network_key_seq_num: 0,
            outgoing_nwk_fc: 100,
            tc_link_key: [0xBB; 16],
            outgoing_aps_fc: 200,
            devices: Vec::new(),
            gp_keys: Vec::new(),
            gp_replay: Vec::new(),
            source_routes: Vec::new(),
        };
        let mut blob = encode_snapshot(&snap);
        let orig_payload_len = u32::from_le_bytes([blob[6], blob[7], blob[8], blob[9]]);
        // Append 1000 zero-length TAG_DEVICE_ENTRY TLVs (len < 19): pre-scan must not
        // preallocate 1000 DeviceSnapshot slots, and decode must reject the malformed TLV.
        let count = 1000u32;
        let new_payload_len = orig_payload_len + count * TLV_HEADER_LEN as u32;
        blob[6..10].copy_from_slice(&new_payload_len.to_le_bytes());
        for _ in 0..count {
            blob.push(TAG_DEVICE_ENTRY);
            blob.extend_from_slice(&0u16.to_le_bytes());
        }
        assert_eq!(decode_snapshot(&blob), Err(NvError::BackendError));
    }

    #[test]
    fn snapshot_source_routes_tlv_roundtrip_and_validation() {
        let routes = alloc::vec![
            SourceRouteSnapshotEntry {
                dst_addr: 0x1059,
                relays: Vec::new(),
            },
            SourceRouteSnapshotEntry {
                dst_addr: 0x3CF5,
                relays: alloc::vec![0x1680],
            },
            SourceRouteSnapshotEntry {
                dst_addr: 0x4C64,
                relays: alloc::vec![0x83D1, 0x6B84],
            },
        ];
        let snap = CoordinatorSnapshot {
            pan_id: 0x1A62,
            extended_pan_id: 0x0012_4B00_14A5_0001,
            ext_addr: 0x0012_4B00_14A5_0001,
            channel: 15,
            nwk_update_id: 1,
            network_key: [0xAA; 16],
            network_key_seq_num: 0,
            outgoing_nwk_fc: 100,
            tc_link_key: [0xBB; 16],
            outgoing_aps_fc: 200,
            devices: Vec::new(),
            gp_keys: Vec::new(),
            gp_replay: Vec::new(),
            source_routes: routes.clone(),
        };
        let encoded = encode_snapshot(&snap);
        assert_eq!(encoded.len(), snapshot_encoded_len(&snap));
        let decoded = decode_snapshot(&encoded).unwrap();
        assert_eq!(decoded, snap);
        assert_eq!(decoded.source_routes, routes);

        // Helper to inject a raw TAG_SOURCE_ROUTE before the trailing TAG_CRC32 and recompute CRC32.
        let with_raw_sr_tlv = |payload: &[u8]| -> Vec<u8> {
            let mut base_snap = snap.clone();
            base_snap.source_routes.clear();
            let mut blob = encode_snapshot(&base_snap);
            let crc_tlv_len = TLV_HEADER_LEN + 4;
            let body_end = blob.len() - crc_tlv_len;
            blob.truncate(body_end);
            blob.push(TAG_SOURCE_ROUTE);
            blob.extend_from_slice(&(payload.len() as u16).to_le_bytes());
            blob.extend_from_slice(payload);
            let new_payload_len = (blob.len() - SNAPSHOT_HEADER_LEN + crc_tlv_len) as u32;
            blob[6..10].copy_from_slice(&new_payload_len.to_le_bytes());
            let crc = crc32_ieee(&blob);
            blob.push(TAG_CRC32);
            blob.extend_from_slice(&4u16.to_le_bytes());
            blob.extend_from_slice(&crc.to_le_bytes());
            blob
        };

        // Truncated TAG_SOURCE_ROUTE (< 3 bytes) rejected.
        assert_eq!(
            decode_snapshot(&with_raw_sr_tlv(&[0x59, 0x10])),
            Err(NvError::BackendError)
        );
        // Mismatched relay_count vs byte length rejected.
        assert_eq!(
            decode_snapshot(&with_raw_sr_tlv(&[0xF5, 0x3C, 2, 0x80, 0x16])),
            Err(NvError::BackendError)
        );
        // Duplicate hop in relay list rejected.
        assert_eq!(
            decode_snapshot(&with_raw_sr_tlv(&[0xF5, 0x3C, 2, 0x80, 0x16, 0x80, 0x16])),
            Err(NvError::BackendError)
        );
        // Self-loop hop (hop == dst_addr) rejected.
        assert_eq!(
            decode_snapshot(&with_raw_sr_tlv(&[0xF5, 0x3C, 1, 0xF5, 0x3C])),
            Err(NvError::BackendError)
        );
        // Coordinator (0x0000) and broadcast/reserved (0xFFF8) dst_addr rejected on decode.
        assert_eq!(
            decode_snapshot(&with_raw_sr_tlv(&[0x00, 0x00, 0])),
            Err(NvError::BackendError)
        );
        assert_eq!(
            decode_snapshot(&with_raw_sr_tlv(&[0xF8, 0xFF, 0])),
            Err(NvError::BackendError)
        );
        // Coordinator (0x0000) and broadcast/reserved (0xFFF8) relay hop rejected on decode.
        assert_eq!(
            decode_snapshot(&with_raw_sr_tlv(&[0xF5, 0x3C, 1, 0x00, 0x00])),
            Err(NvError::BackendError)
        );
        assert_eq!(
            decode_snapshot(&with_raw_sr_tlv(&[0xF5, 0x3C, 1, 0xF8, 0xFF])),
            Err(NvError::BackendError)
        );
        // relay_count == 13 (> MAX_SOURCE_ROUTE_HOPS == 12) rejected on decode.
        let mut too_many_hops = alloc::vec![0xF5, 0x3C, 13];
        for i in 1u16..=13 {
            too_many_hops.extend_from_slice(&(0x1000 + i).to_le_bytes());
        }
        assert_eq!(
            decode_snapshot(&with_raw_sr_tlv(&too_many_hops)),
            Err(NvError::BackendError)
        );

        // encode_snapshot filters invalid-hop entries so decode_snapshot(&encode_snapshot(&snap))
        // always round-trips cleanly.
        let mut mixed_snap = snap.clone();
        mixed_snap.source_routes = alloc::vec![
            SourceRouteSnapshotEntry {
                dst_addr: 0x0000,
                relays: Vec::new(),
            },
            SourceRouteSnapshotEntry {
                dst_addr: 0xFFF8,
                relays: Vec::new(),
            },
            SourceRouteSnapshotEntry {
                dst_addr: 0x1111,
                relays: alloc::vec![0x0000],
            },
            SourceRouteSnapshotEntry {
                dst_addr: 0x1112,
                relays: alloc::vec![0xFFF8],
            },
            SourceRouteSnapshotEntry {
                dst_addr: 0x1113,
                relays: alloc::vec![0x1113],
            },
            SourceRouteSnapshotEntry {
                dst_addr: 0x1114,
                relays: alloc::vec![0x2001, 0x2001],
            },
            SourceRouteSnapshotEntry {
                dst_addr: 0x1115,
                relays: (0x3001u16..=0x300D).collect(),
            },
            SourceRouteSnapshotEntry {
                dst_addr: 0x3CF5,
                relays: alloc::vec![0x1680],
            },
        ];
        let mixed_encoded = encode_snapshot(&mixed_snap);
        assert_eq!(mixed_encoded.len(), snapshot_encoded_len(&mixed_snap));
        let mixed_decoded = decode_snapshot(&mixed_encoded)
            .expect("encoded snapshot with filtered invalid routes must always decode");
        assert_eq!(
            mixed_decoded.source_routes,
            alloc::vec![SourceRouteSnapshotEntry {
                dst_addr: 0x3CF5,
                relays: alloc::vec![0x1680],
            }]
        );

        // Backward-compat: decoding a v2 snapshot without any TAG_SOURCE_ROUTE yields empty source_routes.
        let mut v2_no_routes = snap;
        v2_no_routes.source_routes.clear();
        let v2_blob = encode_snapshot(&v2_no_routes);
        let v2_decoded = decode_snapshot(&v2_blob).expect("v2 snapshot without TAG_SOURCE_ROUTE");
        assert!(v2_decoded.source_routes.is_empty());
        assert_eq!(v2_decoded, v2_no_routes);

        // Zero-allocation scalar decode matches full decode and rejects corrupt CRC.
        let scalars = decode_snapshot_scalars(&v2_blob).expect("decode_snapshot_scalars");
        assert_eq!(scalars.pan_id, v2_no_routes.pan_id);
        assert_eq!(scalars.extended_pan_id, v2_no_routes.extended_pan_id);
        assert_eq!(scalars.ext_addr, v2_no_routes.ext_addr);
        assert_eq!(scalars.channel, v2_no_routes.channel);
        assert_eq!(scalars.network_key, v2_no_routes.network_key);
        assert_eq!(scalars.outgoing_nwk_fc, v2_no_routes.outgoing_nwk_fc);
        assert_eq!(scalars.outgoing_aps_fc, v2_no_routes.outgoing_aps_fc);
        let mut bad = v2_blob;
        *bad.last_mut().unwrap() ^= 0xFF;
        assert_eq!(
            decode_snapshot_scalars(&bad).unwrap_err(),
            NvError::BackendError
        );
    }
}
