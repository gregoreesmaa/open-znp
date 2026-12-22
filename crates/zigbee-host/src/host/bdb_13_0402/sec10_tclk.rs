// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zigbee Base Device Behavior (BDB) Security (`13-0402-13` §10.1–10.3, `docs/SPEC_INDEX.md` #2):
//! - §10.1 Install Codes (`register_install_code`, `register_install_code_key`,
//!   `bdbJoinUsesInstallCodeKey`).
//! - §10.2–10.3 Trust Center Link Key (TCLK) exchange (`Request-Key`, `Transport-Key(TCLK)`,
//!   `Verify-Key`, `Confirm-Key`, `tclk_cipher_cache`, and compact live `tclk_diag` ring).

use alloc::vec::Vec;

use ieee802154_core::aes_ccm::{Aes128, CcmError};
use ieee802154_core::frame::{FrameType, MAX_PSDU_LEN};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::aps_zcl::{
    aes_mmo_hash_slices, build_confirm_key_aps_into, build_transport_link_key_aps,
    build_transport_link_key_aps_with_cipher,
    decrypt_aps_command_payload_with_parsed_aux_cipher_into, derive_install_code_link_key,
    derive_key_verify_hash, ApsDeliveryMode, ApsHeader, ApsZclError, ConfirmKeyCommand,
    RequestKeyCommand, TransportLinkKeyCommand, VerifyKeyCommand, APS_STATUS_ILLEGAL_REQUEST,
    APS_STATUS_NOT_SUPPORTED, APS_STATUS_SECURITY_FAIL, APS_STATUS_SUCCESS,
    REQUEST_KEY_TYPE_TC_LINK_KEY, STANDARD_KEY_TYPE_APP_LINK_KEY, ZIGBEE_ALLIANCE_09_KEY,
};
use crate::host::{
    HostError, HostEvent, PendingJoinTimeout, PendingTclkCmdRetry, RxApsMeta, ZigbeeHost,
    BDB_TC_NODE_JOIN_TIMEOUT_US, COORDINATOR_SHORT_ADDR, DEV_FLAG_HAS_APS_FC, DEV_FLAG_HAS_NWK_FC,
    MAX_PENDING_TCLK, MAX_PENDING_TCLK_CMD_RETRIES, PENDING_REJOIN_SLEEPY_TTL_US,
    TCLK_CMD_MAX_RETRIES, TCLK_CMD_RETRY_INTERVAL_US,
};
use crate::nwk::{
    build_leave_cmd, DeviceType, LeaveCmd, NeighborEntry, NwkAuxSecHeader, NwkHeader, ZigbeeKeyType,
};

pub(in crate::host) const TCLK_CIPHER_CACHE_CAP: usize = 4;
/// Capacity of the compact TCLK / join / APS-command diagnostic ring buffer.
pub(in crate::host) const TCLK_DIAG_RING_CAP: usize = 24;

/// Compact 8-byte diagnostic record for live TCLK / join / leave debugging.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::host) struct TclkDiagEvent {
    /// Event kind:
    /// 1=NodeDescReq0, 2=ReqKeyRx, 3=TxTransportTclk, 4=VerifyKeyOk,
    /// 5=VerifyKeyFail, 6=ApsCmdErr, 7=DevLeave, 8=AssocJoin, 9=ApsCmdDup,
    /// 10=ConfirmKeyAck.
    kind: u8,
    /// Event-specific flags or error code.
    detail: u8,
    /// Device 16-bit short address.
    short_addr: u16,
    /// Event-specific 16-bit payload (e.g. `(cmd_id << 8) | aps_counter`, `tsn`, or `ieee & 0xFFFF`).
    extra: u16,
    /// Relative millisecond timestamp (`(now_us / 1000) as u16`).
    time_ms: u16,
}

pub(in crate::host) const DIAG_NODE_DESC_REQ0: u8 = 1;
pub(in crate::host) const DIAG_REQ_KEY_RX: u8 = 2;
pub(in crate::host) const DIAG_TX_TRANSPORT_TCLK: u8 = 3;
pub(in crate::host) const DIAG_VERIFY_KEY_OK: u8 = 4;
pub(in crate::host) const DIAG_VERIFY_KEY_FAIL: u8 = 5;
pub(in crate::host) const DIAG_APS_CMD_ERR: u8 = 6;
pub(in crate::host) const DIAG_DEV_LEAVE: u8 = 7;
pub(in crate::host) const DIAG_ASSOC_JOIN: u8 = 8;
pub(in crate::host) const DIAG_APS_CMD_DUP: u8 = 9;
pub(in crate::host) const DIAG_CONFIRM_KEY_ACK: u8 = 10;

impl ZigbeeHost {
    #[cold]
    #[inline(never)]
    pub(in crate::host) fn record_tclk_diag(
        &mut self,
        kind: u8,
        detail: u8,
        short_addr: u16,
        extra: u16,
        now_us: u64,
    ) {
        let idx = usize::from(self.tclk_diag_head);
        if kind == DIAG_DEV_LEAVE && self.tclk_diag_count > 0 {
            let prev_idx = if idx == 0 {
                TCLK_DIAG_RING_CAP - 1
            } else {
                idx - 1
            };
            let prev = self.tclk_diag_ring[prev_idx];
            if prev.kind == kind && prev.short_addr == short_addr && prev.extra == extra {
                return;
            }
        }
        self.tclk_diag_ring[idx] = TclkDiagEvent {
            kind,
            detail,
            short_addr,
            extra,
            time_ms: (now_us / 1000) as u16,
        };
        self.tclk_diag_head = (if idx + 1 == TCLK_DIAG_RING_CAP {
            0
        } else {
            idx + 1
        }) as u8;
        if usize::from(self.tclk_diag_count) < TCLK_DIAG_RING_CAP {
            self.tclk_diag_count += 1;
        }
        self.tclk_diag_total = self.tclk_diag_total.wrapping_add(1);
    }

    /// Encode the compact TCLK/join diagnostic ring into `out` in chronological order:
    /// `[total: u16 LE, count: u8, cap: u8, count * (kind: u8, detail: u8, short: u16 LE, extra: u16 LE, time_ms: u16 LE)]`.
    pub fn encode_tclk_diag(&self, out: &mut [u8]) -> usize {
        if out.len() < 4 {
            return 0;
        }
        let max_entries = ((out.len() - 4) / 8).min(usize::from(self.tclk_diag_count));
        out[0..2].copy_from_slice(&self.tclk_diag_total.to_le_bytes());
        out[2] = max_entries as u8;
        out[3] = TCLK_DIAG_RING_CAP as u8;
        let count = usize::from(self.tclk_diag_count);
        let oldest = if count < TCLK_DIAG_RING_CAP {
            0
        } else {
            usize::from(self.tclk_diag_head)
        };
        let skip = count.saturating_sub(max_entries);
        let mut pos = 4;
        for i in 0..max_entries {
            let ev = self.tclk_diag_ring[(oldest + skip + i) % TCLK_DIAG_RING_CAP];
            out[pos] = ev.kind;
            out[pos + 1] = ev.detail;
            out[pos + 2..pos + 4].copy_from_slice(&ev.short_addr.to_le_bytes());
            out[pos + 4..pos + 6].copy_from_slice(&ev.extra.to_le_bytes());
            out[pos + 6..pos + 8].copy_from_slice(&ev.time_ms.to_le_bytes());
            pos += 8;
        }
        pos
    }

    /// Validate a Zigbee 3.0 Install Code (with 2-byte CRC-16) and register its derived
    /// 16-byte preconfigured Trust Center Link Key for `device_ieee` (`13-0402-13` §10.1).
    pub fn register_install_code(
        &mut self,
        device_ieee: u64,
        install_code_with_crc: &[u8],
    ) -> Result<Zeroizing<[u8; 16]>, ApsZclError> {
        let link_key = Zeroizing::new(derive_install_code_link_key(install_code_with_crc)?);
        self.register_install_code_key(device_ieee, *link_key);
        Ok(link_key)
    }

    /// Number of currently registered install-code Trust Center Link Keys.
    pub fn install_code_key_count(&self) -> usize {
        self.install_code_keys.len()
    }

    /// Register a pre-derived 16-byte install-code Trust Center Link Key directly for `device_ieee`
    /// (e.g. ZNP `APP_CNF_BDB_ADD_INSTALLCODE` with `format == 0x02`).
    pub fn register_install_code_key(&mut self, device_ieee: u64, mut key: [u8; 16]) {
        const MAX_INSTALL_CODE_KEYS: usize = 32;
        self.install_code_seq = self.install_code_seq.wrapping_add(1);
        let seq = self.install_code_seq;
        if !self.install_code_keys.contains_key(&device_ieee)
            && self.install_code_keys.len() >= MAX_INSTALL_CODE_KEYS
        {
            let evict_ieee = self
                .install_code_keys
                .iter()
                .filter(|(&ieee, _)| self.has_verified_tclk(ieee))
                .max_by_key(|(_, entry)| seq.wrapping_sub(entry.seq))
                .map(|(&ieee, _)| ieee)
                .or_else(|| {
                    self.install_code_keys
                        .iter()
                        .filter(|(&ieee, _)| {
                            !self.pending_join_timeouts.contains_key(&ieee)
                                && !self.pending_tclk_keys.contains_key(&ieee)
                        })
                        .max_by_key(|(_, entry)| seq.wrapping_sub(entry.seq))
                        .map(|(&ieee, _)| ieee)
                })
                .or_else(|| {
                    self.install_code_keys
                        .iter()
                        .max_by_key(|(_, entry)| seq.wrapping_sub(entry.seq))
                        .map(|(&ieee, _)| ieee)
                });
            if let Some(evict_ieee) = evict_ieee {
                self.install_code_keys.remove(&evict_ieee);
                self.invalidate_tclk_cipher_cache(evict_ieee);
            }
        }
        self.install_code_keys.insert(
            device_ieee,
            super::super::InstallCodeEntry {
                seq,
                key: Zeroizing::new(key),
            },
        );
        key.zeroize();
        self.invalidate_tclk_cipher_cache(device_ieee);
    }

    /// Enable or disable Zigbee 3.0 BDB `bdbJoinUsesInstallCodeKey` policy (`13-0402-13` §10.1).
    ///
    /// When enabled, joining devices without a pre-registered install-code link key in
    /// `install_code_keys` are refused during MAC Association and APS `Update-Device`
    /// (`StandardUnsecuredJoin`).
    pub fn set_join_uses_install_code_key(&mut self, enabled: bool) {
        self.join_uses_install_code_key = enabled;
    }

    /// Return whether Zigbee 3.0 BDB `bdbJoinUsesInstallCodeKey` enforcement is active.
    pub fn join_uses_install_code_key(&self) -> bool {
        self.join_uses_install_code_key
    }

    pub(in crate::host) fn has_pending_join_capacity_for_parent(
        &self,
        device_ieee: u64,
        parent_short: u16,
        now_us: u64,
    ) -> bool {
        if self.pending_join_timeouts.contains_key(&device_ieee) {
            return true;
        }
        if self.pending_join_timeouts.len() >= MAX_PENDING_TCLK {
            return false;
        }
        let parent_count = self
            .pending_join_timeouts
            .values()
            .filter(|p| p.parent_short == parent_short && now_us < p.deadline_us)
            .count();
        let cap = if parent_short == COORDINATOR_SHORT_ADDR {
            crate::host::MAX_DIRECT_MAC_PENDING_JOINS
        } else {
            crate::host::MAX_PENDING_JOINS_PER_PARENT
        };
        parent_count < cap
    }

    pub(in crate::host) fn record_pending_join_timeout(
        &mut self,
        device_ieee: u64,
        parent_short: u16,
        device_short: u16,
        now_us: u64,
    ) {
        self.record_pending_join_timeout_with_ed(
            device_ieee,
            parent_short,
            device_short,
            now_us,
            false,
            false,
        );
    }

    pub(in crate::host) fn record_pending_join_timeout_with_ed(
        &mut self,
        device_ieee: u64,
        parent_short: u16,
        device_short: u16,
        now_us: u64,
        is_direct_end_device: bool,
        rx_on_when_idle: bool,
    ) {
        let deadline_us = now_us.saturating_add(BDB_TC_NODE_JOIN_TIMEOUT_US);
        if let Some(entry) = self.pending_join_timeouts.get_mut(&device_ieee) {
            entry.parent_short = parent_short;
            entry.device_short = device_short;
            entry.deadline_us = deadline_us;
            entry.is_direct_end_device = is_direct_end_device;
            entry.rx_on_when_idle = rx_on_when_idle;
            return;
        }
        if self.pending_join_timeouts.len() >= MAX_PENDING_TCLK {
            if let Some(oldest_ieee) = self
                .pending_join_timeouts
                .iter()
                .min_by_key(|(_, e)| e.deadline_us)
                .map(|(&k, _)| k)
            {
                self.pending_join_timeouts.remove(&oldest_ieee);
            }
        }
        self.pending_join_timeouts.insert(
            device_ieee,
            PendingJoinTimeout {
                parent_short,
                device_short,
                deadline_us,
                is_direct_end_device,
                rx_on_when_idle,
            },
        );
    }

    pub(in crate::host) fn tick_tclk_timeouts(&mut self, now_us: u64) {
        for (_, expires_at_us, _) in self.pending_tclk_keys.values_mut() {
            if *expires_at_us == 0 {
                *expires_at_us = now_us.saturating_add(BDB_TC_NODE_JOIN_TIMEOUT_US);
            }
        }
        self.pending_tclk_keys
            .retain(|_, (_, expires_at_us, _)| *expires_at_us > now_us);
        if self.pending_join_timeouts.is_empty() {
            return;
        }
        loop {
            let Some((device_ieee, entry)) = self
                .pending_join_timeouts
                .iter()
                .find(|(_, e)| e.deadline_us <= now_us)
                .map(|(&ieee, &e)| (ieee, e))
            else {
                break;
            };
            self.pending_join_timeouts.remove(&device_ieee);
            if !self.config.tc_require_key_exchange {
                continue;
            }
            let has_verified_link_key = self
                .devices
                .get(&device_ieee)
                .and_then(|d| d.link_key.as_ref())
                .is_some();
            if has_verified_link_key {
                continue;
            }
            if entry.parent_short != COORDINATOR_SHORT_ADDR {
                if self.immediate_tx.len() < crate::host::MAX_IMMEDIATE_TX.saturating_sub(8) {
                    if let Some(parent_ieee) = self.short_to_ieee.get(&entry.parent_short).copied()
                    {
                        let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
                        if let Ok(len) = self.build_remove_device_spinel_into(
                            entry.parent_short,
                            parent_ieee,
                            device_ieee,
                            &mut spinel_buf,
                        ) {
                            self.push_immediate_tx_slice(&spinel_buf[..len]);
                        }
                    }
                }
                self.purge_device_state(entry.device_short, device_ieee);
            } else if entry.device_short != COORDINATOR_SHORT_ADDR && entry.device_short < 0xFFF8 {
                let is_sleepy = self.is_sleepy_direct_neighbor(entry.device_short);
                let leave_frame = if is_sleepy
                    || self.immediate_tx.len() < crate::host::MAX_IMMEDIATE_TX.saturating_sub(8)
                {
                    let leave_bytes = build_leave_cmd(&LeaveCmd {
                        remove_children: false,
                        request: true,
                        rejoin: false,
                    });
                    self.build_encrypted_nwk_command_spinel_with_options(
                        entry.device_short,
                        entry.device_short,
                        Some(device_ieee),
                        Some(self.config.ext_addr),
                        1,
                        &leave_bytes,
                    )
                    .ok()
                } else {
                    None
                };
                self.purge_device_state(entry.device_short, device_ieee);
                if let Some(frame) = leave_frame {
                    if is_sleepy {
                        self.enqueue_indirect_spinel_for_ieee_with_denied(
                            device_ieee,
                            frame,
                            now_us,
                            true,
                        );
                        if self.indirect_tx_len(device_ieee) > 0 {
                            self.register_rejoin_poll_alias(entry.device_short, device_ieee);
                        }
                    } else {
                        self.push_immediate_tx(frame);
                    }
                }
            } else {
                self.purge_device_state(entry.device_short, device_ieee);
            }
        }
    }

    #[inline]
    fn is_prioritized_tclk_device(&self, device_ieee: u64, now_us: u64) -> bool {
        self.pending_join_timeouts
            .get(&device_ieee)
            .is_some_and(|p| now_us < p.deadline_us)
            || self.install_code_keys.contains_key(&device_ieee)
            || self
                .devices
                .get(&device_ieee)
                .is_some_and(|r| r.link_key.is_some())
    }

    pub(in crate::host) fn stage_pending_tclk(
        &mut self,
        device_ieee: u64,
        new_tclk: &[u8; 16],
        now_us: u64,
    ) -> bool {
        let new_tclk_z = Zeroizing::new(*new_tclk);
        self.pending_tclk_seq = self.pending_tclk_seq.wrapping_add(1);
        let seq = self.pending_tclk_seq;
        let expires_at_us = if now_us == 0 {
            0
        } else {
            now_us.saturating_add(BDB_TC_NODE_JOIN_TIMEOUT_US)
        };
        if let Some((slot_seq, slot_exp, old_key)) = self.pending_tclk_keys.get_mut(&device_ieee) {
            *slot_seq = seq;
            *slot_exp = expires_at_us;
            *old_key = new_tclk_z;
            return true;
        }
        if self.pending_tclk_keys.len() >= MAX_PENDING_TCLK {
            self.pending_tclk_keys
                .retain(|_, (_, exp, _)| *exp == 0 || now_us < *exp);
        }
        if self.pending_tclk_keys.len() >= MAX_PENDING_TCLK {
            let evict_unprioritized = self
                .pending_tclk_keys
                .iter()
                .filter(|(&k, _)| !self.is_prioritized_tclk_device(k, now_us))
                .max_by_key(|(_, (s, _, _))| seq.wrapping_sub(*s))
                .map(|(&k, _)| k);
            if let Some(oldest_ieee) = evict_unprioritized {
                self.pending_tclk_keys.remove(&oldest_ieee);
            } else if self.is_prioritized_tclk_device(device_ieee, now_us) {
                if let Some(oldest_ieee) = self
                    .pending_tclk_keys
                    .iter()
                    .max_by_key(|(_, (s, _, _))| seq.wrapping_sub(*s))
                    .map(|(&k, _)| k)
                {
                    self.pending_tclk_keys.remove(&oldest_ieee);
                }
            } else {
                return false;
            }
        }
        self.pending_tclk_keys
            .insert(device_ieee, (seq, expires_at_us, new_tclk_z));
        true
    }

    /// Stage a caller-supplied unique CSPRNG Trust Center Link Key for `device_ieee`.
    ///
    /// Must be called before the joining device sends APS `Request-Key` (`0x08`).
    /// The staged key is NOT promoted to `device_link_keys` until `Verify-Key` (`0x0F`)
    /// succeeds with a valid `HMAC-AES-MMO(TCLK, 0x03)` hash.
    pub fn register_pending_tclk(&mut self, device_ieee: u64, mut new_tclk: [u8; 16]) {
        self.stage_pending_tclk(device_ieee, &new_tclk, self.last_tick_us);
        new_tclk.zeroize();
    }

    /// Configure a 32-byte CSPRNG seed for automatic per-device TCLK generation when an APS
    /// `Request-Key(TCLK = 0x04)` arrives without a pre-staged entry in `pending_tclk_keys`.
    pub fn set_tclk_rng_seed(&mut self, mut seed: [u8; 32]) {
        if let Some(ref mut old) = self.tclk_rng_seed {
            old.zeroize();
        }
        self.tclk_rng_seed = Some(seed);
        seed.zeroize();
    }

    pub(in crate::host) fn generate_tclk(&mut self, device_ieee: u64) -> Option<[u8; 16]> {
        const DOMAIN: &[u8; 14] = b"ZIGBEE_TCLK_V1";
        self.tclk_rng_seed.as_ref()?;
        let current_key = Zeroizing::new(*self.device_link_key_ref(device_ieee));
        let seed = self.tclk_rng_seed.as_ref()?;
        let ieee_le = device_ieee.to_le_bytes();
        let aps_fc_le = self.aps_frame_counter.to_le_bytes();
        for _ in 0..16 {
            self.tclk_rng_counter = self.tclk_rng_counter.wrapping_add(1);
            let cnt_le = self.tclk_rng_counter.to_le_bytes();
            let key = aes_mmo_hash_slices(&[DOMAIN, seed, &ieee_le, &cnt_le, &aps_fc_le]);
            let is_zero = bool::from(key.ct_eq(&[0u8; 16]));
            let is_wk = bool::from(key.ct_eq(&ZIGBEE_ALLIANCE_09_KEY));
            let is_same = bool::from(key.ct_eq(&*current_key));
            if !is_zero && !is_wk && !is_same {
                return Some(key);
            }
        }
        None
    }

    #[inline]
    pub(in crate::host) fn invalidate_tclk_cipher_cache(&mut self, device_ieee: u64) {
        for slot in self.tclk_cipher_cache.iter_mut() {
            if slot.as_ref().is_some_and(|(ieee, _)| *ieee == device_ieee) {
                *slot = None;
            }
        }
    }

    pub(in crate::host) fn device_custom_link_key_ref(
        &self,
        device_ieee: u64,
    ) -> Option<&[u8; 16]> {
        self.devices
            .get(&device_ieee)
            .and_then(|d| d.link_key.as_ref())
            .or_else(|| self.install_code_keys.get(&device_ieee).map(|k| &**k))
    }

    pub(in crate::host) fn device_link_key_ref(&self, device_ieee: u64) -> &[u8; 16] {
        self.device_custom_link_key_ref(device_ieee)
            .unwrap_or(&ZIGBEE_ALLIANCE_09_KEY)
    }

    /// Decrypt an APS command/data payload using a device's custom link key if provisioned
    /// (with 4-slot expanded AES-128 cipher cache for `DataKey` and constant-time key verification),
    /// or the well-known `ZigBeeAlliance09` cipher otherwise.
    ///
    /// Returns `(aps_frame_counter, plaintext_len, has_custom_link_key)`.
    /// Callers must have already parsed and validated `NwkAuxSecHeader` (`key_type == DataKey`).
    pub(in crate::host) fn decrypt_aps_with_device_key(
        &mut self,
        full_aps_frame: &[u8],
        aps_hdr_len: usize,
        aps_aux: &NwkAuxSecHeader,
        aps_aux_len: usize,
        device_ieee: u64,
        out_plaintext: &mut [u8],
    ) -> Result<(u32, usize, bool), ApsZclError> {
        if aps_hdr_len > full_aps_frame.len() {
            return Err(ApsZclError::TooShort);
        }
        if let Some(custom_key) = self.device_custom_link_key_ref(device_ieee).copied() {
            let custom_key = Zeroizing::new(custom_key);
            let cipher: &Aes128 = if let Some((_, cipher)) = self
                .tclk_cipher_cache
                .iter_mut()
                .flatten()
                .find(|(ieee, _)| *ieee == device_ieee)
            {
                if !cipher.matches_key(&custom_key) {
                    *cipher = Aes128::new(&custom_key);
                }
                &*cipher
            } else {
                let slot_idx = self
                    .tclk_cipher_cache
                    .iter()
                    .position(Option::is_none)
                    .unwrap_or_else(|| {
                        let idx = usize::from(self.tclk_cipher_cache_next) % TCLK_CIPHER_CACHE_CAP;
                        self.tclk_cipher_cache_next = ((idx + 1) % TCLK_CIPHER_CACHE_CAP) as u8;
                        idx
                    });
                &self.tclk_cipher_cache[slot_idx]
                    .insert((device_ieee, Aes128::new(&custom_key)))
                    .1
            };
            let (fc, len) = decrypt_aps_command_payload_with_parsed_aux_cipher_into(
                full_aps_frame,
                aps_hdr_len,
                aps_aux,
                aps_aux_len,
                cipher,
                ZigbeeKeyType::DataKey,
                Some(device_ieee),
                out_plaintext,
            )?;
            Ok((fc, len, true))
        } else {
            let data_cipher = Aes128::new(&ZIGBEE_ALLIANCE_09_KEY);
            let (fc, len) = decrypt_aps_command_payload_with_parsed_aux_cipher_into(
                full_aps_frame,
                aps_hdr_len,
                aps_aux,
                aps_aux_len,
                &data_cipher,
                ZigbeeKeyType::DataKey,
                Some(device_ieee),
                out_plaintext,
            )?;
            Ok((fc, len, false))
        }
    }

    /// Return the active Trust Center Link Key for `device_ieee` (verified TCLK,
    /// registered install-code key, or fallback [`ZIGBEE_ALLIANCE_09_KEY`]).
    ///
    /// Unverified keys staged in `pending_tclk_keys` are intentionally excluded until
    /// `Verify-Key` succeeds.
    pub fn device_link_key(&self, device_ieee: u64) -> [u8; 16] {
        *self.device_link_key_ref(device_ieee)
    }

    /// Return `true` if `device_ieee` has a verified unique Trust Center Link Key in `devices`.
    pub fn has_verified_tclk(&self, device_ieee: u64) -> bool {
        self.devices
            .get(&device_ieee)
            .is_some_and(|r| r.link_key.is_some())
    }

    /// Return the initial join link key for `device_ieee`: its registered install-code key
    /// if present, otherwise [`ZIGBEE_ALLIANCE_09_KEY`]. Used for `Transport-Key(NWK)` on
    /// MAC Association so factory-reset Zigbee 3.0 devices can re-pair while keeping their
    /// previously verified TCLK intact until `Verify-Key` succeeds.
    pub fn initial_join_link_key(&self, device_ieee: u64) -> [u8; 16] {
        *self
            .install_code_keys
            .get(&device_ieee)
            .map(|k| &**k)
            .unwrap_or(&ZIGBEE_ALLIANCE_09_KEY)
    }

    /// Handle a Zigbee 3.0 TCLK `Request-Key` (`0x08`) using an explicit caller-supplied
    /// unique CSPRNG `new_tclk` (`13-0402-13` §10.3.2).
    ///
    /// Stages `new_tclk` in `pending_tclk_keys` without overwriting `device_link_keys[device_ieee]`
    /// until `Verify-Key` (`0x0F`) succeeds, and returns the NWK+APS-encrypted `Transport-Key`
    /// (`0x04` TCLK) Spinel frame.
    #[inline(never)]
    pub fn handle_tclk_request_key_with_new_key(
        &mut self,
        src_short: u16,
        device_ieee: u64,
        mut new_tclk: [u8; 16],
    ) -> Result<Vec<u8>, HostError> {
        let res = self
            .handle_tclk_request_key_with_new_key_at(
                src_short,
                device_ieee,
                &new_tclk,
                self.last_tick_us,
                false,
                None,
            )
            .map(|(_, _, frame)| frame);
        new_tclk.zeroize();
        res
    }

    #[inline(never)]
    fn handle_tclk_request_key_with_new_key_at(
        &mut self,
        src_short: u16,
        device_ieee: u64,
        new_tclk: &[u8; 16],
        now_us: u64,
        use_initial_join_key: bool,
        relay_override: Option<&[u16]>,
    ) -> Result<(u8, Vec<u8>, Vec<u8>), HostError> {
        let current_key = self.device_link_key_ref(device_ieee);
        let is_zero = bool::from(new_tclk.ct_eq(&[0u8; 16]));
        let is_wk = bool::from(new_tclk.ct_eq(&ZIGBEE_ALLIANCE_09_KEY));
        let is_same = bool::from(new_tclk.ct_eq(current_key));
        if is_zero || is_wk || is_same {
            return Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)));
        }
        let cmd = TransportLinkKeyCommand {
            link_key: *new_tclk,
            dst_ieee: device_ieee,
            src_ieee: self.config.ext_addr,
        };
        let aps_cnt = self.shaper.alloc_aps_counter();
        let aps_fc = self.alloc_aps_frame_counter()?;
        let aps_bytes = if use_initial_join_key {
            if let Some(ic_key) = self.install_code_keys.get(&device_ieee) {
                build_transport_link_key_aps(&cmd, aps_cnt, aps_fc, ic_key)?
            } else {
                let klk_cipher = Aes128::new(&crate::aps_zcl::ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY);
                build_transport_link_key_aps_with_cipher(&cmd, aps_cnt, aps_fc, &klk_cipher)?
            }
        } else if let Some(custom_key) = self.device_custom_link_key_ref(device_ieee) {
            build_transport_link_key_aps(&cmd, aps_cnt, aps_fc, custom_key)?
        } else {
            let klk_cipher = Aes128::new(&crate::aps_zcl::ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY);
            build_transport_link_key_aps_with_cipher(&cmd, aps_cnt, aps_fc, &klk_cipher)?
        };
        let frame = self.build_encrypted_nwk_data_spinel_with_relays(
            src_short,
            true,
            relay_override,
            &aps_bytes,
        )?;
        self.stage_pending_tclk(device_ieee, new_tclk, now_us);
        Ok((aps_cnt, aps_bytes, frame))
    }

    fn enqueue_pending_tclk_cmd_retry(
        &mut self,
        src_short: u16,
        aps_counter: u8,
        aps_bytes: Vec<u8>,
        relay_override: Option<&[u16]>,
        prioritized: bool,
        now_us: u64,
    ) {
        self.pending_tclk_cmd_retries
            .retain(|r| r.src_short != src_short);
        if self.pending_tclk_cmd_retries.len() >= MAX_PENDING_TCLK_CMD_RETRIES {
            if let Some(idx) = self
                .pending_tclk_cmd_retries
                .iter()
                .position(|r| !r.prioritized)
            {
                self.pending_tclk_cmd_retries.remove(idx);
            } else if prioritized {
                self.pending_tclk_cmd_retries.remove(0);
            } else {
                return;
            }
        }
        let mut relays_buf = [0u16; crate::nwk::MAX_SOURCE_ROUTE_HOPS];
        let mut relays_len = 0u8;
        if let Some(relays) = relay_override {
            let n = relays.len().min(relays_buf.len());
            relays_buf[..n].copy_from_slice(&relays[..n]);
            relays_len = n as u8;
        }
        self.pending_tclk_cmd_retries.push(PendingTclkCmdRetry {
            src_short,
            aps_counter,
            aps_bytes,
            next_retry_us: now_us.saturating_add(TCLK_CMD_RETRY_INTERVAL_US),
            retries_left: TCLK_CMD_MAX_RETRIES,
            relay_override: relays_buf,
            relay_override_len: relays_len,
            prioritized,
        });
    }

    /// Handle a Zigbee 3.0 TCLK `Verify-Key` (`0x0F`) by checking `HMAC-AES-MMO(TCLK, 0x03)`
    /// against the staged pending TCLK (or existing active link key) and returning
    /// `(verified, confirm_key_spinel_frame)` (`13-0402-13` §10.3.2).
    ///
    /// A staged key in `pending_tclk_keys` is promoted to `device_link_keys` ONLY when
    /// verification succeeds.
    #[inline(never)]
    pub fn handle_tclk_verify_key(
        &mut self,
        src_short: u16,
        cmd: &VerifyKeyCommand,
    ) -> Result<(bool, Vec<u8>), HostError> {
        let now_us = self.last_tick_us;
        let rx_ctx = crate::host::RxContext {
            mac_src_ok: true,
            auth_known_or_bound: false,
        };
        let (verified, _, _, frame) =
            self.handle_tclk_verify_key_inner(src_short, cmd, true, false, false, rx_ctx, now_us)?;
        Ok((verified, frame.unwrap_or_default()))
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::type_complexity)]
    fn handle_tclk_verify_key_inner(
        &mut self,
        src_short: u16,
        cmd: &VerifyKeyCommand,
        aps_secured: bool,
        was_relayed: bool,
        gate_failure_tx: bool,
        rx_ctx: crate::host::RxContext,
        now_us: u64,
    ) -> Result<(bool, u8, Vec<u8>, Option<Vec<u8>>), HostError> {
        // 05-3474-23 §4.4.7.2.3 steps 2–3 (p. 448) & Table 4-9 (p. 431):
        // - StandardKeyType == 0x03 (Application Link Key) on Trust Center -> 0xA3 ILLEGAL_REQUEST
        // - StandardKeyType not in {0x04, 0x03} -> 0xAA NOT_SUPPORTED
        // - StandardKeyType == 0x04 (Trust Center Link Key) -> verify hash or 0xAD SECURITY_FAIL
        let (mut verified, promote_pending, mut confirm_status) = match cmd.key_type {
            REQUEST_KEY_TYPE_TC_LINK_KEY => {
                let (candidate, is_pending) = if let Some((_, _, pending)) = self
                    .pending_tclk_keys
                    .get(&cmd.src_ieee)
                    .filter(|(_, expires_at_us, _)| *expires_at_us == 0 || now_us < *expires_at_us)
                {
                    (Some(&**pending), true)
                } else {
                    (self.device_custom_link_key_ref(cmd.src_ieee), false)
                };
                if let Some(tclk) = candidate {
                    let expected = Zeroizing::new(derive_key_verify_hash(tclk));
                    let ok = bool::from(expected.ct_eq(&cmd.initiator_hash));
                    (
                        ok,
                        ok && is_pending,
                        if ok {
                            APS_STATUS_SUCCESS
                        } else {
                            APS_STATUS_SECURITY_FAIL
                        },
                    )
                } else {
                    (false, false, APS_STATUS_SECURITY_FAIL)
                }
            }
            STANDARD_KEY_TYPE_APP_LINK_KEY => (false, false, APS_STATUS_ILLEGAL_REQUEST),
            _ => (false, false, APS_STATUS_NOT_SUPPORTED),
        };

        if promote_pending {
            if let Some((_, _, promoted)) = self.pending_tclk_keys.remove(&cmd.src_ieee) {
                if let Some(rec) = self.ensure_device_entry_mut(cmd.src_ieee) {
                    if let Some(ref mut old_slot) = rec.link_key {
                        old_slot.zeroize();
                    }
                    rec.link_key = Some(*promoted);
                    rec.incoming_aps_fc = 0;
                    rec.flags &= !DEV_FLAG_HAS_APS_FC;
                    self.install_code_keys.remove(&cmd.src_ieee);
                    self.addr_table_dirty = true;
                    self.rx_fc_dirty = true;
                    self.invalidate_tclk_cipher_cache(cmd.src_ieee);
                    self.invalidate_export_order();
                } else {
                    verified = false;
                    confirm_status = APS_STATUS_SECURITY_FAIL;
                }
            }
        }
        // VENDOR-QUIRK(innr-orvibo-moes): Clear recently-left suppression on verified TCLK.
        #[cfg(feature = "vendor-quirks")]
        if verified {
            self.recently_left_ieees.remove(&cmd.src_ieee);
        }
        if verified && (promote_pending || aps_secured) {
            self.clear_aged_out_child(cmd.src_ieee);
            let pending_join = self.pending_join_timeouts.remove(&cmd.src_ieee);
            if let Some(pjt) = pending_join {
                if pjt.device_short == src_short
                    && src_short != COORDINATOR_SHORT_ADDR
                    && src_short < 0xFFF8
                {
                    let existing_ieee = self.short_to_ieee.get(&src_short).copied();
                    let displaced_other = existing_ieee.is_some_and(|e| e != cmd.src_ieee);
                    let blocked_by_tclk_collision = displaced_other
                        && existing_ieee.is_some_and(|ieee| {
                            self.devices
                                .get(&ieee)
                                .is_some_and(|r| r.link_key.is_some())
                        });
                    if !blocked_by_tclk_collision {
                        let preserved_route =
                            if pjt.parent_short != COORDINATOR_SHORT_ADDR && was_relayed {
                                self.source_routes
                                    .get_relays(src_short)
                                    .filter(|r| {
                                        if displaced_other {
                                            r.first() == Some(&pjt.parent_short)
                                        } else {
                                            r.contains(&pjt.parent_short)
                                        }
                                    })
                                    .map(<[u16]>::to_vec)
                            } else {
                                None
                            };
                        self.handle_direct_child_roamed(pjt.parent_short, src_short, cmd.src_ieee);
                        self.bind_short_to_ieee(src_short, cmd.src_ieee);
                        if pjt.parent_short == COORDINATOR_SHORT_ADDR {
                            if !was_relayed {
                                self.source_routes.remove(src_short);
                            }
                        } else if let Some(relays) = preserved_route {
                            self.source_routes.insert(src_short, relays, now_us);
                        } else if was_relayed {
                            self.seed_fallback_source_route_from_parent(
                                pjt.parent_short,
                                src_short,
                                now_us,
                            );
                        }
                    }
                }
            }
            self.promote_pending_tc_rejoin_new_short(cmd.src_ieee, src_short, now_us);
            let is_known_router = self
                .neighbors
                .get(src_short)
                .is_some_and(|n| n.device_type == DeviceType::Router);
            let direct_sleepy_tc_rejoin = !was_relayed
                && !is_known_router
                && self
                    .pending_tc_rejoin_fc_reset
                    .get(&cmd.src_ieee)
                    .is_some_and(|e| {
                        e.is_direct_rejoin
                            && e.is_sleepy_direct_rejoin
                            && now_us.saturating_sub(e.ts_us)
                                <= crate::host::PENDING_TC_REJOIN_FC_RESET_TTL_US
                    });
            let sleepy_hint_us = self
                .pending_rejoin_sleepy
                .remove(&cmd.src_ieee)
                .or_else(|| direct_sleepy_tc_rejoin.then_some(now_us));
            if let Some(hint_us) = sleepy_hint_us {
                if !was_relayed
                    && !is_known_router
                    && now_us.saturating_sub(hint_us) <= PENDING_REJOIN_SLEEPY_TTL_US
                    && pending_join.is_none_or(|pjt| pjt.parent_short == COORDINATOR_SHORT_ADDR)
                    && src_short != COORDINATOR_SHORT_ADDR
                    && src_short < 0xFFF8
                    && self.short_to_ieee.get(&src_short) == Some(&cmd.src_ieee)
                    && self.ieee_to_short(cmd.src_ieee) == Some(src_short)
                    && (direct_sleepy_tc_rejoin
                        || self.source_routes.get_relays(src_short).is_none())
                {
                    if direct_sleepy_tc_rejoin {
                        self.source_routes.remove(src_short);
                    }
                    let mut child_state_changed = false;
                    let effective_max = self.effective_max_end_device_children();
                    if self.end_device_children.contains(&cmd.src_ieee)
                        || (effective_max > 0
                            && self.end_device_children.len() < usize::from(effective_max))
                    {
                        child_state_changed |= self.add_end_device_child(cmd.src_ieee);
                        self.child_keepalive_received.insert(cmd.src_ieee);
                    }
                    if self.end_device_children.contains(&cmd.src_ieee) {
                        child_state_changed |= self.set_neighbor_rx_on_when_idle(src_short, false);
                        self.upsert_neighbor(NeighborEntry {
                            short_addr: src_short,
                            ext_addr: Some(cmd.src_ieee),
                            device_type: DeviceType::EndDevice,
                            incoming_cost: 1,
                            outgoing_cost: 1,
                            age: 0,
                            lqi: 255,
                            last_seen_us: now_us,
                        });
                    }
                    if child_state_changed {
                        self.addr_table_dirty = true;
                    }
                }
            } else if let Some(pjt) = pending_join {
                if !was_relayed
                    && !is_known_router
                    && pjt.parent_short == COORDINATOR_SHORT_ADDR
                    && pjt.is_direct_end_device
                    && pjt.rx_on_when_idle
                    && src_short != COORDINATOR_SHORT_ADDR
                    && src_short < 0xFFF8
                    && self.short_to_ieee.get(&src_short) == Some(&cmd.src_ieee)
                    && self.ieee_to_short(cmd.src_ieee) == Some(src_short)
                    && self.source_routes.get_relays(src_short).is_none()
                {
                    let mut child_state_changed = false;
                    let effective_max = self.effective_max_end_device_children();
                    if self.end_device_children.contains(&cmd.src_ieee)
                        || (effective_max > 0
                            && self.end_device_children.len() < usize::from(effective_max))
                    {
                        child_state_changed |= self.add_end_device_child(cmd.src_ieee);
                        self.child_keepalive_received.insert(cmd.src_ieee);
                    }
                    if self.end_device_children.contains(&cmd.src_ieee) {
                        child_state_changed |= self.set_neighbor_rx_on_when_idle(src_short, true);
                        self.upsert_neighbor(NeighborEntry {
                            short_addr: src_short,
                            ext_addr: Some(cmd.src_ieee),
                            device_type: DeviceType::EndDevice,
                            incoming_cost: 1,
                            outgoing_cost: 1,
                            age: 0,
                            lqi: 255,
                            last_seen_us: now_us,
                        });
                    }
                    if child_state_changed {
                        self.addr_table_dirty = true;
                    }
                }
            }
        }

        if !verified && gate_failure_tx {
            let has_headroom = self.immediate_tx.len()
                < crate::host::MAX_IMMEDIATE_TX.saturating_sub(8)
                || self.is_sleepy_reply_target(src_short, now_us);
            if !has_headroom || !self.allow_verify_key_fail_reply(cmd.src_ieee, rx_ctx, now_us) {
                return Ok((false, 0, Vec::new(), None));
            }
        }
        let confirm = ConfirmKeyCommand {
            status: confirm_status,
            key_type: cmd.key_type,
            dst_ieee: cmd.src_ieee,
        };
        let aps_cnt = self.shaper.alloc_aps_counter();
        let has_key_entry = self.device_custom_link_key_ref(cmd.src_ieee).is_some()
            || self.has_active_pending_tclk(cmd.src_ieee, now_us);
        let encrypt_confirm = cmd.key_type == REQUEST_KEY_TYPE_TC_LINK_KEY && has_key_entry;
        let (aps_bytes, frame) = if encrypt_confirm {
            if verified {
                let prev_ts = self
                    .last_confirm_keys
                    .iter()
                    .find(|&&(s, _, _)| s == src_short)
                    .map(|&(_, _, ts)| ts);
                let grace_start_us = if promote_pending || aps_secured {
                    now_us
                } else {
                    prev_ts.unwrap_or(now_us)
                };
                self.last_confirm_keys.retain(|&(s, _, _)| s != src_short);
                if self.last_confirm_keys.len() >= MAX_PENDING_TCLK_CMD_RETRIES {
                    self.last_confirm_keys.remove(0);
                }
                self.last_confirm_keys
                    .push((src_short, Some(aps_cnt), grace_start_us));
            }
            let tclk = Zeroizing::new(*self.device_link_key_ref(cmd.src_ieee));
            let aps_fc = self.alloc_aps_frame_counter()?;
            let mut aps_buf = Zeroizing::new([0u8; 32]);
            let aps_len = build_confirm_key_aps_into(
                &confirm,
                aps_cnt,
                aps_fc,
                self.config.ext_addr,
                &tclk,
                aps_buf.as_mut_slice(),
            )?;
            let frame =
                self.build_encrypted_nwk_data_spinel(src_short, true, &aps_buf[..aps_len])?;
            let aps_bytes = if verified {
                aps_buf[..aps_len].to_vec()
            } else {
                Vec::new()
            };
            (aps_bytes, frame)
        } else {
            let mut aps_buf = [0u8; 16];
            let hdr_len = ApsHeader::command(aps_cnt, false, true).try_encode_into(&mut aps_buf)?;
            let confirm_bytes = confirm.encode();
            aps_buf[hdr_len..hdr_len + confirm_bytes.len()].copy_from_slice(&confirm_bytes);
            let frame = self.build_encrypted_nwk_data_spinel(
                src_short,
                true,
                &aps_buf[..hdr_len + confirm_bytes.len()],
            )?;
            (Vec::new(), frame)
        };
        Ok((verified, aps_cnt, aps_bytes, Some(frame)))
    }

    /// Dispatch an incoming APS `Request-Key` (`0x08`) command for BDB TCLK exchange
    /// (`13-0402-13` §10.3.2).
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn handle_aps_request_key_cmd(
        &mut self,
        nwk_header: &NwkHeader,
        aps: &ApsHeader,
        cmd_payload: &[u8],
        aps_originator_ieee: u64,
        use_initial_join_key: bool,
        was_relayed: bool,
        rx_ctx: crate::host::RxContext,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        if aps.delivery_mode != ApsDeliveryMode::Unicast
            || nwk_header.dst_addr != COORDINATOR_SHORT_ADDR
        {
            return Err(HostError::ApsZcl(ApsZclError::InvalidDeliveryMode(
                aps.delivery_mode as u8,
            )));
        }
        let req = RequestKeyCommand::parse(cmd_payload)?;
        self.record_tclk_diag(
            DIAG_REQ_KEY_RX,
            u8::from(aps.security)
                | (u8::from(aps.ack_request) << 1)
                | ((req.key_type & 0x0F) << 4),
            src_addr,
            u16::from(aps.aps_counter),
            now_us,
        );
        if !aps.security {
            return Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled));
        }
        self.clear_pending_tunnel_retry(aps_originator_ieee);
        if req.key_type == REQUEST_KEY_TYPE_TC_LINK_KEY {
            let pjt = self
                .pending_join_timeouts
                .get(&aps_originator_ieee)
                .copied();
            let has_pending_join_timeout = pjt.is_some_and(|p| now_us < p.deadline_us);
            let has_custom = self
                .device_custom_link_key_ref(aps_originator_ieee)
                .is_some();
            if use_initial_join_key
                && !self.install_code_keys.contains_key(&aps_originator_ieee)
                && (self.join_uses_install_code_key
                    || (!self.is_permit_join_open(now_us) && !has_pending_join_timeout))
            {
                return Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled));
            }
            if !has_custom
                && (self.join_uses_install_code_key
                    || (!self.is_permit_join_open(now_us) && !has_pending_join_timeout))
            {
                return Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled));
            }
            const REQ_KEY_PER_IEEE_COOLDOWN_US: u64 = 500_000;
            const MAX_REQ_KEY_TRACKED: usize = 32;
            if self
                .req_key_last_us
                .get(&aps_originator_ieee)
                .is_some_and(|&prev| now_us.saturating_sub(prev) < REQ_KEY_PER_IEEE_COOLDOWN_US)
            {
                return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
            }
            if self.immediate_tx.len() >= crate::host::MAX_IMMEDIATE_TX.saturating_sub(8) {
                let will_reply_sleepy = !was_relayed
                    && (self.is_sleepy_direct_neighbor(src_addr)
                        || self
                            .pending_rejoin_sleepy
                            .contains_key(&aps_originator_ieee)
                        || pjt.is_some_and(|pjt| {
                            pjt.device_short == src_addr
                                && pjt.parent_short == COORDINATOR_SHORT_ADDR
                                && pjt.is_direct_end_device
                                && !pjt.rx_on_when_idle
                                && now_us < pjt.deadline_us
                        }));
                if !will_reply_sleepy {
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                }
            }
            let mut was_staged = false;
            if let Some(&(_, exp, _)) = self.pending_tclk_keys.get(&aps_originator_ieee) {
                if exp != 0 && now_us >= exp {
                    self.pending_tclk_keys.remove(&aps_originator_ieee);
                } else {
                    was_staged = true;
                }
            }
            let is_unassoc = !has_custom && !has_pending_join_timeout;
            if is_unassoc {
                if !was_staged {
                    self.pending_tclk_keys
                        .retain(|_, (_, exp, _)| *exp == 0 || now_us < *exp);
                    if self.pending_tclk_keys.len() >= MAX_PENDING_TCLK
                        && self
                            .pending_tclk_keys
                            .keys()
                            .all(|&k| self.is_prioritized_tclk_device(k, now_us))
                    {
                        return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                    }
                }
                if self.immediate_tx.len() >= crate::host::MAX_IMMEDIATE_TX.saturating_sub(8) {
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                }
                if self.unassoc_req_key_window_count > 0
                    && now_us.saturating_sub(self.unassoc_req_key_window_start_us) < 1_000_000
                {
                    if self.unassoc_req_key_window_count >= crate::host::UNASSOC_REQ_KEY_MAX_PER_SEC
                    {
                        return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                    }
                    self.unassoc_req_key_window_count =
                        self.unassoc_req_key_window_count.saturating_add(1);
                } else {
                    self.unassoc_req_key_window_start_us = now_us;
                    self.unassoc_req_key_window_count = 1;
                }
            }
            let new_tclk = Zeroizing::new(
                if let Some((_, _, staged)) = self
                    .pending_tclk_keys
                    .get(&aps_originator_ieee)
                    .filter(|(_, exp, _)| *exp == 0 || now_us < *exp)
                {
                    **staged
                } else if let Some(generated) = self.generate_tclk(aps_originator_ieee) {
                    generated
                } else {
                    return Err(HostError::MissingPendingTclk(aps_originator_ieee));
                },
            );
            let mut relay_override_buf = [0u16; crate::nwk::MAX_SOURCE_ROUTE_HOPS];
            let mut relay_override_len = 0usize;
            if src_addr != COORDINATOR_SHORT_ADDR && src_addr < 0xFFF8 {
                if !self.short_to_ieee.contains_key(&src_addr)
                    && self.ieee_to_short(aps_originator_ieee).is_none()
                {
                    self.bind_short_to_ieee(src_addr, aps_originator_ieee);
                }
                if let Some(pjt) = pjt {
                    if pjt.device_short == src_addr {
                        if pjt.parent_short == COORDINATOR_SHORT_ADDR {
                            if !was_relayed {
                                self.source_routes.remove(src_addr);
                                if pjt.is_direct_end_device
                                    && !pjt.rx_on_when_idle
                                    && now_us < pjt.deadline_us
                                {
                                    self.record_pending_rejoin_sleepy(aps_originator_ieee, now_us);
                                }
                            }
                        } else if was_relayed {
                            self.pending_rejoin_sleepy.remove(&aps_originator_ieee);
                            let displaced_other = self
                                .short_to_ieee
                                .get(&src_addr)
                                .is_some_and(|&e| e != aps_originator_ieee);
                            let stale_parent_route = self
                                .source_routes
                                .get_relays(src_addr)
                                .is_some_and(|r| !r.contains(&pjt.parent_short));
                            if displaced_other || stale_parent_route {
                                relay_override_len = self.fill_fallback_source_route_from_parent(
                                    pjt.parent_short,
                                    src_addr,
                                    &mut relay_override_buf,
                                );
                            } else if self.source_routes.get_relays(src_addr).is_none() {
                                self.seed_fallback_source_route_from_parent(
                                    pjt.parent_short,
                                    src_addr,
                                    now_us,
                                );
                            }
                        }
                    }
                }
            }
            let relay_override =
                (relay_override_len > 0).then_some(&relay_override_buf[..relay_override_len]);
            let (tk_aps_cnt, tk_aps_bytes, tk_frame) = self
                .handle_tclk_request_key_with_new_key_at(
                    src_addr,
                    aps_originator_ieee,
                    &new_tclk,
                    now_us,
                    use_initial_join_key,
                    relay_override,
                )?;
            if self.req_key_last_us.len() >= MAX_REQ_KEY_TRACKED {
                self.req_key_last_us
                    .retain(|_, &mut ts| now_us.saturating_sub(ts) < REQ_KEY_PER_IEEE_COOLDOWN_US);
                if self.req_key_last_us.len() >= MAX_REQ_KEY_TRACKED {
                    if let Some(oldest) = self
                        .req_key_last_us
                        .iter()
                        .min_by_key(|(_, &ts)| ts)
                        .map(|(&k, _)| k)
                    {
                        self.req_key_last_us.remove(&oldest);
                    }
                }
            }
            self.req_key_last_us.insert(aps_originator_ieee, now_us);
            self.enqueue_pending_tclk_cmd_retry(
                src_addr,
                tk_aps_cnt,
                tk_aps_bytes,
                relay_override,
                !is_unassoc,
                now_us,
            );
            self.record_tclk_diag(
                DIAG_TX_TRANSPORT_TCLK,
                u8::from(has_custom) | (u8::from(was_staged) << 1),
                src_addr,
                (self.aps_frame_counter & 0xFFFF) as u16,
                now_us,
            );
            if let Some(relays) = relay_override {
                self.maybe_enqueue_aps_ack_with_relays(src_addr, aps, relays, aps.security, rx_ctx);
                self.push_immediate_tx(tk_frame);
            } else {
                if aps.security {
                    self.maybe_enqueue_aps_ack_critical(src_addr, aps, rx_ctx, now_us);
                } else {
                    self.maybe_enqueue_aps_ack(src_addr, aps, rx_ctx, now_us);
                }
                self.enqueue_reply_spinel_with_aps_counter(
                    src_addr,
                    tk_frame,
                    now_us,
                    Some(tk_aps_cnt),
                );
            }
            return Ok((
                HostEvent::TclkRequested {
                    src_addr,
                    device_ieee: aps_originator_ieee,
                },
                None,
            ));
        }
        Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None))
    }

    fn allow_verify_key_fail_reply(
        &mut self,
        ieee: u64,
        rx_ctx: crate::host::RxContext,
        now_us: u64,
    ) -> bool {
        if !rx_ctx.mac_src_ok {
            return false;
        }
        if self
            .verify_key_fail_last_us
            .get(&ieee)
            .is_some_and(|&last| {
                now_us.saturating_sub(last) < crate::host::VERIFY_KEY_FAIL_PER_IEEE_COOLDOWN_US
            })
        {
            return false;
        }
        if self.verify_key_fail_window_count > 0
            && now_us.saturating_sub(self.verify_key_fail_window_start_us) < 1_000_000
        {
            if self.verify_key_fail_window_count >= crate::host::VERIFY_KEY_FAIL_MAX_PER_SEC {
                return false;
            }
            self.verify_key_fail_window_count = self.verify_key_fail_window_count.saturating_add(1);
        } else {
            self.verify_key_fail_window_start_us = now_us;
            self.verify_key_fail_window_count = 1;
        }
        if self.verify_key_fail_last_us.len() >= crate::host::MAX_VERIFY_KEY_FAIL_TRACKED {
            self.verify_key_fail_last_us.retain(|_, &mut ts| {
                now_us.saturating_sub(ts) < crate::host::VERIFY_KEY_FAIL_PER_IEEE_COOLDOWN_US
            });
            if self.verify_key_fail_last_us.len() >= crate::host::MAX_VERIFY_KEY_FAIL_TRACKED {
                if let Some(oldest) = self
                    .verify_key_fail_last_us
                    .iter()
                    .min_by_key(|(_, &ts)| ts)
                    .map(|(&k, _)| k)
                {
                    self.verify_key_fail_last_us.remove(&oldest);
                }
            }
        }
        self.verify_key_fail_last_us.insert(ieee, now_us);
        true
    }

    fn enqueue_failed_confirm_key_reply_slice(
        &mut self,
        src_addr: u16,
        confirm_frame: &[u8],
        now_us: u64,
    ) {
        if self.is_sleepy_reply_target(src_addr, now_us) {
            if let Some(dst_ieee) = self.short_to_ieee.get(&src_addr).copied() {
                let _ = self.enqueue_direct_pjt_indirect_spinel(
                    dst_ieee,
                    confirm_frame.to_vec(),
                    now_us,
                    true,
                );
                return;
            }
        }
        if self.immediate_tx.len() < crate::host::MAX_IMMEDIATE_TX.saturating_sub(8) {
            self.push_immediate_tx_slice(confirm_frame);
        }
    }

    /// Dispatch an incoming APS `Verify-Key` (`0x0F`) command for BDB TCLK verification
    /// (`13-0402-13` §10.2.5 / §10.3.2 & `05-3474-23` §4.6.3.7.1).
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn handle_aps_verify_key_cmd(
        &mut self,
        nwk_header: &NwkHeader,
        aps: &ApsHeader,
        cmd_payload: &[u8],
        aps_originator_ieee: u64,
        verified_pending_aps_fc: Option<u32>,
        deferred_nwk_fc: Option<(u64, u32)>,
        was_relayed: bool,
        rx_ctx: crate::host::RxContext,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        // Zigbee PRO r22 §4.6.3.7.1 & BDB §10.2.5: Verify-Key MUST be unicast
        // directly to the Trust Center (reject broadcast/groupcast or non-TC dst).
        if aps.delivery_mode != ApsDeliveryMode::Unicast
            || nwk_header.dst_addr >= 0xFFF8
            || nwk_header.dst_addr != COORDINATOR_SHORT_ADDR
        {
            return Err(HostError::ApsZcl(ApsZclError::InvalidDeliveryMode(
                aps.delivery_mode as u8,
            )));
        }
        // Joining Zigbee 3.0 devices transmit Verify-Key with NWK security
        // only (`aps.security = false`). Allow both `aps.security == false`
        // and `aps.security == true`; the payload itself authenticates key
        // possession via HMAC-AES-MMO(TCLK, 0x03).
        let verify = VerifyKeyCommand::parse(cmd_payload)?;
        let had_pending = self.has_active_pending_tclk(verify.src_ieee, now_us);
        self.clear_pending_tunnel_retry(aps_originator_ieee);
        if verify.src_ieee != aps_originator_ieee {
            self.record_tclk_diag(
                DIAG_VERIFY_KEY_FAIL,
                1 | (u8::from(aps.security) << 7),
                src_addr,
                u16::from(aps.aps_counter),
                now_us,
            );
            self.maybe_enqueue_aps_ack(src_addr, aps, rx_ctx, now_us);
            if (self.immediate_tx.len() < crate::host::MAX_IMMEDIATE_TX.saturating_sub(8)
                || self.is_sleepy_reply_target(src_addr, now_us))
                && self.allow_verify_key_fail_reply(aps_originator_ieee, rx_ctx, now_us)
            {
                let confirm = ConfirmKeyCommand {
                    status: APS_STATUS_SECURITY_FAIL,
                    key_type: verify.key_type,
                    dst_ieee: verify.src_ieee,
                };
                let aps_cnt = self.shaper.alloc_aps_counter();
                let mut aps_buf = [0u8; 16];
                let hdr_len =
                    ApsHeader::command(aps_cnt, false, true).try_encode_into(&mut aps_buf)?;
                let confirm_bytes = confirm.encode();
                aps_buf[hdr_len..hdr_len + confirm_bytes.len()].copy_from_slice(&confirm_bytes);
                let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
                let frame_len = self.build_encrypted_nwk_data_spinel_into(
                    src_addr,
                    true,
                    &aps_buf[..hdr_len + confirm_bytes.len()],
                    &mut spinel_buf,
                )?;
                self.enqueue_failed_confirm_key_reply_slice(
                    src_addr,
                    &spinel_buf[..frame_len],
                    now_us,
                );
            }
            return Ok((
                HostEvent::TclkVerifyFailed {
                    device_ieee: verify.src_ieee,
                },
                None,
            ));
        }
        let (verified, aps_counter, aps_bytes, confirm_frame) = self.handle_tclk_verify_key_inner(
            src_addr,
            &verify,
            aps.security,
            was_relayed,
            true,
            rx_ctx,
            now_us,
        )?;
        if verified {
            self.record_tclk_diag(
                DIAG_VERIFY_KEY_OK,
                u8::from(aps.security) | (u8::from(had_pending) << 1),
                src_addr,
                u16::from(aps.aps_counter),
                now_us,
            );
            if had_pending || verified_pending_aps_fc.is_some() {
                if let Some((fc_ieee, nwk_fc)) =
                    deferred_nwk_fc.filter(|&(ieee, _)| ieee == verify.src_ieee)
                {
                    if let Some(rec) = self.ensure_device_entry_mut(fc_ieee) {
                        rec.incoming_nwk_fc = nwk_fc;
                        rec.flags |= DEV_FLAG_HAS_NWK_FC;
                        self.rx_fc_dirty = true;
                    }
                    if let Some(entry) = self.pending_tc_rejoin_fc_reset.get_mut(&fc_ieee) {
                        if entry.tc_rejoin_new_short.is_some() {
                            entry.allow_fc_reset = false;
                        } else {
                            self.pending_tc_rejoin_fc_reset.remove(&fc_ieee);
                        }
                    }
                } else if was_relayed
                    && self
                        .pending_tc_rejoin_fc_reset
                        .get(&verify.src_ieee)
                        .is_some_and(|entry| {
                            entry.allow_fc_reset
                                && now_us.saturating_sub(entry.ts_us)
                                    <= crate::host::PENDING_TC_REJOIN_FC_RESET_TTL_US
                        })
                {
                    if let Some(entry) = self.pending_tc_rejoin_fc_reset.get_mut(&verify.src_ieee) {
                        if entry.tc_rejoin_new_short.is_some() {
                            entry.allow_fc_reset = false;
                        } else {
                            self.pending_tc_rejoin_fc_reset.remove(&verify.src_ieee);
                        }
                    }
                    if let Some(rec) = self.ensure_device_entry_mut(verify.src_ieee) {
                        rec.incoming_nwk_fc = 0;
                        rec.flags &= !DEV_FLAG_HAS_NWK_FC;
                        self.rx_fc_dirty = true;
                    }
                    self.prev_nwk_incoming_fc.remove(&verify.src_ieee);
                }
            }
            if let Some(pending_fc) = verified_pending_aps_fc {
                if let Some(rec) = self.ensure_device_entry_mut(verify.src_ieee) {
                    rec.incoming_aps_fc = pending_fc;
                    rec.flags |= DEV_FLAG_HAS_APS_FC;
                    self.rx_fc_dirty = true;
                }
            }
        } else {
            self.record_tclk_diag(
                DIAG_VERIFY_KEY_FAIL,
                2 | (u8::from(aps.security) << 7),
                src_addr,
                u16::from(aps.aps_counter),
                now_us,
            );
        }
        if verified {
            self.maybe_enqueue_aps_ack_critical(src_addr, aps, rx_ctx, now_us);
        } else {
            self.maybe_enqueue_aps_ack(src_addr, aps, rx_ctx, now_us);
        }
        if verified {
            if had_pending
                || aps.security
                || self
                    .pending_tclk_cmd_retries
                    .iter()
                    .any(|r| r.src_short == src_addr)
            {
                self.enqueue_pending_tclk_cmd_retry(
                    src_addr,
                    aps_counter,
                    aps_bytes,
                    None,
                    true,
                    now_us,
                );
            }
            if let Some(confirm_frame) = confirm_frame {
                self.enqueue_reply_spinel_with_aps_counter(
                    src_addr,
                    confirm_frame,
                    now_us,
                    Some(aps_counter),
                );
            }
        } else if let Some(confirm_frame) = confirm_frame {
            self.enqueue_failed_confirm_key_reply_slice(src_addr, &confirm_frame, now_us);
        }
        if verified {
            Ok((
                HostEvent::TclkVerified {
                    device_ieee: verify.src_ieee,
                },
                None,
            ))
        } else {
            Ok((
                HostEvent::TclkVerifyFailed {
                    device_ieee: verify.src_ieee,
                },
                None,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::ZigbeeHostConfig;

    fn test_host() -> ZigbeeHost {
        let cfg = ZigbeeHostConfig::new(0x1A62, 0x0012_4B00_0000_0001, [0x5Au8; 16], 15);
        ZigbeeHost::new(cfg)
    }

    #[test]
    fn pending_tclk_seq_wraparound_evicts_genuinely_oldest_entry() {
        // Unprioritized branch: seq wraps u32::MAX -> 0.
        let mut host = test_host();
        host.pending_tclk_seq = u32::MAX - 2;
        let now_us = 1_000_000;
        for i in 1..=(MAX_PENDING_TCLK as u64) {
            let key = [i as u8; 16];
            assert!(host.stage_pending_tclk(i, &key, now_us));
        }
        assert_eq!(host.pending_tclk_keys.len(), MAX_PENDING_TCLK);
        assert_eq!(host.pending_tclk_keys.get(&1).unwrap().0, u32::MAX - 1);
        assert_eq!(host.pending_tclk_keys.get(&2).unwrap().0, u32::MAX);
        assert_eq!(host.pending_tclk_keys.get(&3).unwrap().0, 0);

        // Next insert must evict ieee=1 (seq = u32::MAX - 1), NOT ieee=3 (seq = 0).
        let next_ieee = (MAX_PENDING_TCLK as u64) + 1;
        assert!(host.stage_pending_tclk(next_ieee, &[0xAA; 16], now_us));
        assert!(!host.pending_tclk_keys.contains_key(&1));
        assert!(host.pending_tclk_keys.contains_key(&2));
        assert!(host.pending_tclk_keys.contains_key(&3));
        assert!(host.pending_tclk_keys.contains_key(&next_ieee));

        // Second insert after wraparound must evict ieee=2 (seq = u32::MAX), keeping ieee=3 (seq = 0).
        let next_ieee_2 = next_ieee + 1;
        assert!(host.stage_pending_tclk(next_ieee_2, &[0xBB; 16], now_us));
        assert!(!host.pending_tclk_keys.contains_key(&2));
        assert!(host.pending_tclk_keys.contains_key(&3));
        assert!(host.pending_tclk_keys.contains_key(&next_ieee_2));

        // Prioritized branch: all entries prioritized, seq wraps u32::MAX -> 0.
        let mut host = test_host();
        host.pending_tclk_seq = u32::MAX - 1;
        for i in 1..=(MAX_PENDING_TCLK as u64) {
            host.record_pending_join_timeout(i, 0x1000 + (i as u16 / 8), 0x2000 + i as u16, now_us);
            assert!(host.stage_pending_tclk(i, &[i as u8; 16], now_us));
        }
        assert_eq!(host.pending_tclk_keys.get(&1).unwrap().0, u32::MAX);
        assert_eq!(host.pending_tclk_keys.get(&2).unwrap().0, 0);

        let prio_next = (MAX_PENDING_TCLK as u64) + 1;
        host.register_install_code_key(prio_next, [0xCC; 16]);
        assert!(host.stage_pending_tclk(prio_next, &[0xDD; 16], now_us));
        assert!(!host.pending_tclk_keys.contains_key(&1));
        assert!(host.pending_tclk_keys.contains_key(&2));
        assert!(host.pending_tclk_keys.contains_key(&prio_next));
    }

    #[test]
    fn verify_key_cleans_up_install_code_entry_on_tclk_promotion() {
        let mut host = test_host();
        let dev_ieee = 0x0015_8D00_1234_5678u64;
        let dev_short = 0x3456u16;
        let ic_key = [0x33u8; 16];
        let new_tclk = [0x77u8; 16];

        host.register_install_code_key(dev_ieee, ic_key);
        host.register_pending_tclk(dev_ieee, new_tclk);
        assert!(host.install_code_keys.contains_key(&dev_ieee));
        assert!(!host.has_verified_tclk(dev_ieee));

        // Failed Verify-Key must NOT remove the install code entry.
        let bad_verify = VerifyKeyCommand {
            key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
            src_ieee: dev_ieee,
            initiator_hash: [0x00u8; 16],
        };
        let (verified, _) = host.handle_tclk_verify_key(dev_short, &bad_verify).unwrap();
        assert!(!verified);
        assert!(host.install_code_keys.contains_key(&dev_ieee));
        assert!(!host.has_verified_tclk(dev_ieee));

        // Successful Verify-Key promotes pending TCLK and frees the install-code slot.
        let good_verify = VerifyKeyCommand::for_tclk(dev_ieee, &new_tclk);
        let (verified, confirm_frame) = host
            .handle_tclk_verify_key(dev_short, &good_verify)
            .unwrap();
        assert!(verified);
        assert!(!confirm_frame.is_empty());
        assert!(host.has_verified_tclk(dev_ieee));
        assert_eq!(host.device_link_key(dev_ieee), new_tclk);
        assert!(!host.install_code_keys.contains_key(&dev_ieee));
        assert_eq!(host.initial_join_link_key(dev_ieee), ZIGBEE_ALLIANCE_09_KEY);
    }

    #[test]
    fn install_code_eviction_prefers_verified_tclk_entry_over_lowest_ieee() {
        let mut host = test_host();
        for i in 1..=32u64 {
            host.register_install_code_key(i, [i as u8; 16]);
        }
        assert_eq!(host.install_code_keys.len(), 32);

        // Mark ieee=20 as already having a verified TCLK in `devices`.
        host.ensure_device_entry_mut(20).unwrap().link_key = Some([0x99u8; 16]);

        // Inserting a 33rd install code must evict ieee=20 rather than lowest unverified ieee=1.
        host.register_install_code_key(33, [0xEEu8; 16]);
        assert_eq!(host.install_code_keys.len(), 32);
        assert!(!host.install_code_keys.contains_key(&20));
        assert!(host.install_code_keys.contains_key(&1));
        assert!(host.install_code_keys.contains_key(&33));
    }

    #[test]
    #[cfg(not(all(feature = "tables-128", not(feature = "tables-256"))))]
    fn install_code_eviction_uses_true_fifo_insertion_order_within_tiers() {
        let mut host = test_host();
        // Insert descending IEEEs so the oldest entry has the HIGHEST IEEE (1000)
        // and the newest entry has the LOWEST IEEE (969).
        for offset in 0..32u64 {
            let ieee = 1000 - offset;
            host.register_install_code_key(ieee, [offset as u8; 16]);
        }
        assert_eq!(host.install_code_keys.len(), 32);

        // Tier 1 (verified TCLK): mark ieee=980 (older) and ieee=970 (newer) as verified.
        // Eviction must pick 980 (older), NOT 970 (lower IEEE).
        host.ensure_device_entry_mut(980).unwrap().link_key = Some([0x11u8; 16]);
        host.ensure_device_entry_mut(970).unwrap().link_key = Some([0x22u8; 16]);
        host.register_install_code_key(2001, [0xAAu8; 16]);
        assert!(!host.install_code_keys.contains_key(&980));
        assert!(host.install_code_keys.contains_key(&970));
        assert!(host.install_code_keys.contains_key(&2001));

        // Next eviction removes remaining Tier 1 entry 970.
        host.register_install_code_key(2002, [0xBBu8; 16]);
        assert!(!host.install_code_keys.contains_key(&970));
        assert!(host.install_code_keys.contains_key(&2002));

        // Tier 2 (idle, not in pending_join_timeouts or pending_tclk_keys):
        // Oldest remaining idle entry is ieee=1000 (highest IEEE), not 969 (lowest IEEE).
        host.register_install_code_key(2003, [0xCCu8; 16]);
        assert!(!host.install_code_keys.contains_key(&1000));
        assert!(host.install_code_keys.contains_key(&969));
        assert!(host.install_code_keys.contains_key(&2003));

        // Tier 3 (all entries active in pending_join_timeouts / pending_tclk_keys):
        let now_us = 1_000_000;
        let all_ieees: Vec<u64> = host.install_code_keys.keys().copied().collect();
        for ieee in all_ieees {
            host.register_pending_tclk(ieee, [0x55u8; 16]);
            host.record_pending_join_timeout(ieee, 0x0000, (ieee & 0xFFFF) as u16, now_us);
        }
        // Oldest remaining entry is ieee=999 (inserted right after 1000).
        host.register_install_code_key(2004, [0xDDu8; 16]);
        assert!(!host.install_code_keys.contains_key(&999));
        assert!(host.install_code_keys.contains_key(&969));
        assert!(host.install_code_keys.contains_key(&2004));
    }

    #[test]
    fn install_code_seq_wraparound_evicts_genuinely_oldest_entry() {
        let mut host = test_host();
        host.install_code_seq = u32::MAX - 2;
        // Insert descending IEEEs across u32::MAX -> 0 wraparound.
        for offset in 0..32u64 {
            let ieee = 500 - offset;
            host.register_install_code_key(ieee, [offset as u8; 16]);
        }
        assert_eq!(host.install_code_keys.len(), 32);

        // Oldest entry is ieee=500 (seq = u32::MAX - 1); newest is ieee=469 (seq = 29).
        host.register_install_code_key(999, [0xFFu8; 16]);
        assert!(!host.install_code_keys.contains_key(&500));
        assert!(host.install_code_keys.contains_key(&499));
        assert!(host.install_code_keys.contains_key(&469));
        assert!(host.install_code_keys.contains_key(&999));
    }
}
