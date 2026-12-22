// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zigbee PRO Security Services (`05-3474-23` §4.3–4.7, `docs/SPEC_INDEX.md` #1):
//! - APS command security (`Update-Device`, `Tunnel-Data`, `Transport-Key` NWK).
//! - Delegates BDB §10 TCLK (`Request-Key`, `Verify-Key`) commands to `bdb_13_0402::sec10_tclk`.
//! - Submodule: `update_device` (`Update-Device` Trust Center state machine).

mod update_device;

use alloc::boxed::Box;
use alloc::vec::Vec;

use ieee802154_core::aes_ccm::{Aes128, CcmError};
use ieee802154_core::frame::{FrameError, FrameType, MAX_PSDU_LEN};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::aps_zcl::{
    build_remove_device_aps_into, build_switch_key_aps, build_switch_key_aps_into,
    build_transport_key_aps_into, decrypt_aps_command_payload_with_parsed_aux_cipher_into,
    ApsDeliveryMode, ApsHeader, ApsZclError, RemoveDeviceCommand, SwitchKeyCommand,
    TransportKeyCommand, UpdateDeviceCommand, UpdateDeviceStatus, APS_CMD_REQUEST_KEY,
    APS_CMD_TUNNEL_DATA, APS_CMD_UPDATE_DEVICE, APS_CMD_VERIFY_KEY,
};
use crate::host::bdb_13_0402::sec10_tclk::{DIAG_APS_CMD_DUP, DIAG_APS_CMD_ERR};
use crate::host::{
    HostError, HostEvent, RxApsMeta, ZigbeeHost, COORDINATOR_SHORT_ADDR, DEV_FLAG_HAS_APS_FC,
    DEV_FLAG_HAS_NWK_FC,
};
use crate::nwk::{
    NwkAuxSecHeader, NwkError, NwkFrameControl, NwkHeader, ZigbeeKeyType, NWK_BROADCAST_RX_ON_IDLE,
};

/// Post-dispatch action for an APS-secured command's `incoming_aps_fc` (`05-3474-23` §4.4.1.2 Steps 4 & 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApsFcPostAction {
    /// Keep the advanced `incoming_aps_fc` (normal dispatch success or custom-key error).
    Keep,
    /// Keep the advanced `incoming_aps_fc` AND insert into `aps_dup_table` so replays
    /// of an ignored custom-key command cannot re-enter dispatch.
    KeepAndInsertDup,
    /// Roll back `incoming_aps_fc` (and remove newly created device record if `!was_in_devices`).
    /// Strictly gated on global/well-known key frames (`!has_custom_link_key`).
    Rollback,
}

/// Pure decision function encoding `05-3474-23` §4.4.1.2 Steps 4 & 9:
/// - Never roll back `incoming_aps_fc` after CCM* succeeded under a custom/unique link key.
/// - On `IgnoredMacFrame` under a custom link key, also record in `aps_dup_table`.
/// - On `IgnoredMacFrame` or `Err` under a well-known/global key, roll back `incoming_aps_fc`.
#[inline]
pub(crate) const fn decide_aps_fc_rollback(
    has_custom_link_key: bool,
    is_ignored: bool,
    is_err: bool,
) -> ApsFcPostAction {
    if is_ignored {
        if has_custom_link_key {
            ApsFcPostAction::KeepAndInsertDup
        } else {
            ApsFcPostAction::Rollback
        }
    } else if is_err {
        if has_custom_link_key {
            ApsFcPostAction::Keep
        } else {
            ApsFcPostAction::Rollback
        }
    } else {
        ApsFcPostAction::Keep
    }
}

impl ZigbeeHost {
    #[cold]
    #[inline(never)]
    pub(in crate::host) fn rollback_aps_fc(
        &mut self,
        aps_originator_ieee: u64,
        was_in_devices: bool,
        prev_rx_fc_dirty_before_entry: bool,
        aps_fc_rollback: Option<(u32, bool, bool)>,
    ) {
        if let Some((prev_aps_fc, prev_has_aps_fc, prev_rx_fc_dirty)) = aps_fc_rollback {
            if let Some(rec) = self.devices.get_mut(&aps_originator_ieee) {
                rec.incoming_aps_fc = prev_aps_fc;
                if prev_has_aps_fc {
                    rec.flags |= DEV_FLAG_HAS_APS_FC;
                } else {
                    rec.flags &= !DEV_FLAG_HAS_APS_FC;
                }
            }
            self.rx_fc_dirty = prev_rx_fc_dirty;
        }
        if !was_in_devices {
            if self
                .devices
                .get(&aps_originator_ieee)
                .is_some_and(crate::host::DeviceRecord::is_empty)
            {
                self.devices.remove(&aps_originator_ieee);
                self.invalidate_export_order();
            }
            if aps_fc_rollback.is_none() {
                self.rx_fc_dirty = prev_rx_fc_dirty_before_entry;
            }
        }
    }
    #[cold]
    #[inline(never)]
    pub(in crate::host) fn build_tunnel_data_outer_aps_into(
        &mut self,
        dst_ieee: u64,
        inner_aps_bytes: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let outer_aps_cnt = self.shaper.alloc_aps_counter();
        // Zigbee PRO `05-3474-23` §4.4.11 (p. 461) & Table 4-7 (p. 429):
        // Tunnel-Data outer APS header sets security = false, ack_request = false.
        let hdr_len = ApsHeader::command(outer_aps_cnt, false, false).try_encode_into(out)?;
        let total_len = hdr_len
            .checked_add(9)
            .and_then(|n| n.checked_add(inner_aps_bytes.len()))
            .ok_or(HostError::Frame(FrameError::BufferTooSmall))?;
        if total_len > MAX_PSDU_LEN || total_len > out.len() {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        out[hdr_len] = APS_CMD_TUNNEL_DATA;
        out[hdr_len + 1..hdr_len + 9].copy_from_slice(&dst_ieee.to_le_bytes());
        out[hdr_len + 9..total_len].copy_from_slice(inner_aps_bytes);
        Ok(total_len)
    }

    #[cold]
    #[inline(never)]
    pub(in crate::host) fn build_tunnel_data_outer_aps(
        &mut self,
        dst_ieee: u64,
        inner_aps_bytes: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let mut outer_aps = Zeroizing::new([0u8; MAX_PSDU_LEN]);
        let total_len = self.build_tunnel_data_outer_aps_into(
            dst_ieee,
            inner_aps_bytes,
            outer_aps.as_mut_slice(),
        )?;
        Ok(outer_aps[..total_len].to_vec())
    }

    #[cold]
    #[inline(never)]
    pub(in crate::host) fn wrap_transport_key_via_router_spinel(
        &mut self,
        router_short: u16,
        dst_ieee: u64,
        inner_aps_bytes: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let mut outer_aps = Zeroizing::new([0u8; MAX_PSDU_LEN]);
        let total_len = self.build_tunnel_data_outer_aps_into(
            dst_ieee,
            inner_aps_bytes,
            outer_aps.as_mut_slice(),
        )?;
        self.build_encrypted_nwk_data_spinel(router_short, true, &outer_aps[..total_len])
    }

    /// Build a Spinel `IID 1` `StreamRaw` frame carrying an NWK-encrypted APS `Tunnel-Data`
    /// (`0x0E`) command addressed to `router_short`, wrapping the APS-encrypted `Transport-Key`
    /// (Standard Network Key) for `dst_ieee` during a router-mediated join or rejoin.
    #[cold]
    pub fn build_transport_key_via_router_spinel(
        &mut self,
        router_short: u16,
        dst_ieee: u64,
        aps_frame_counter: u32,
        tc_link_key: &[u8; 16],
    ) -> Result<Vec<u8>, HostError> {
        let cmd = TransportKeyCommand {
            network_key: self.config.network_key,
            key_seq_num: self.config.network_key_seq_num,
            dst_ieee,
            src_ieee: self.config.ext_addr,
        };
        let inner_aps_cnt = self.shaper.alloc_aps_counter();
        let mut inner_aps_buf = Zeroizing::new([0u8; 64]);
        let inner_len = build_transport_key_aps_into(
            &cmd,
            inner_aps_cnt,
            aps_frame_counter,
            tc_link_key,
            inner_aps_buf.as_mut_slice(),
        )?;
        self.wrap_transport_key_via_router_spinel(
            router_short,
            dst_ieee,
            &inner_aps_buf[..inner_len],
        )
    }

    #[cold]
    #[inline(never)]
    pub(in crate::host) fn wrap_transport_key_spinel(
        &mut self,
        dst_short: u16,
        dst_ieee: u64,
        aps_bytes: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        // Initial Transport-Key is sent with NWK security disabled (APS layer is encrypted with TC link key).
        let mut nwk_fcf = NwkFrameControl::data_secured();
        nwk_fcf.security = false;
        nwk_fcf.dst_ieee = true;
        nwk_fcf.src_ieee = true;
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: dst_short,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: 1,
            seq_num: self.alloc_nwk_seq(),
            dst_ieee: Some(dst_ieee),
            src_ieee: Some(self.config.ext_addr),
            multicast_ctrl: None,
            source_route: None,
        };
        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let hdr_len = nwk_hdr.encoded_len();
        let total_nwk = hdr_len + aps_bytes.len();
        if total_nwk > MAX_PSDU_LEN {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        nwk_hdr.try_encode_into(&mut nwk_buf[..hdr_len])?;
        nwk_buf[hdr_len..total_nwk].copy_from_slice(aps_bytes);

        let frame = self.wrap_mac_data_ext_dst_spinel(dst_ieee, true, &nwk_buf[..total_nwk])?;
        self.mark_sent_ext_nonce_ieee(dst_ieee);
        self.mark_sent_ext_nonce_short(dst_short);
        Ok(frame)
    }

    /// Build a full Spinel `IID 1` `StreamRaw` frame carrying an APS-encrypted `Transport-Key`
    /// command (encrypted under the Trust Center Link Key, e.g., `ZIGBEE_ALLIANCE_09_KEY`).
    #[cold]
    pub fn build_transport_key_spinel(
        &mut self,
        dst_short: u16,
        dst_ieee: u64,
        aps_frame_counter: u32,
        tc_link_key: &[u8; 16],
    ) -> Result<Vec<u8>, HostError> {
        let cmd = TransportKeyCommand {
            network_key: self.config.network_key,
            key_seq_num: self.config.network_key_seq_num,
            dst_ieee,
            src_ieee: self.config.ext_addr,
        };
        let aps_cnt = self.shaper.alloc_aps_counter();
        let mut aps_buf = Zeroizing::new([0u8; 64]);
        let aps_len = build_transport_key_aps_into(
            &cmd,
            aps_cnt,
            aps_frame_counter,
            tc_link_key,
            aps_buf.as_mut_slice(),
        )?;
        self.wrap_transport_key_spinel(dst_short, dst_ieee, &aps_buf[..aps_len])
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn handle_aps_command_rx(
        &mut self,
        nwk_header: &NwkHeader,
        was_relayed: bool,
        aps: &ApsHeader,
        aps_len: usize,
        aps_aux: Option<(NwkAuxSecHeader, usize)>,
        nwk_payload: &[u8],
        auth_src_ieee: u64,
        auth_src_was_known: bool,
        auth_src_was_bound: bool,
        nwk_src_was_known: bool,
        aps_originator_ieee: u64,
        deferred_nwk_fc: Option<(u64, u32)>,
        rx_ctx: crate::host::RxContext,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let mut verified_pending_aps_fc: Option<u32> = None;
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum ApsKeySource {
            DeviceKey,
            PendingTclk,
            InitialJoinKey,
        }
        if let Some((aps_aux, aps_aux_len)) = aps_aux {
            let mut aps_dec_buf = Zeroizing::new([0u8; MAX_PSDU_LEN]);
            let (aps_fc, dec_len, key_source, has_custom_link_key) = match self
                .decrypt_aps_with_device_key(
                    nwk_payload,
                    aps_len,
                    &aps_aux,
                    aps_aux_len,
                    aps_originator_ieee,
                    aps_dec_buf.as_mut_slice(),
                ) {
                Ok((fc, len, has_custom)) => (fc, len, ApsKeySource::DeviceKey, has_custom),
                Err(err) => {
                    let pending_res = if let Some((_, _, pending_key)) =
                        self.pending_tclk_keys.get(&aps_originator_ieee).filter(
                            |(_, expires_at_us, _)| *expires_at_us == 0 || now_us < *expires_at_us,
                        ) {
                        let pending_cipher = Aes128::new(pending_key);
                        Some(decrypt_aps_command_payload_with_parsed_aux_cipher_into(
                            nwk_payload,
                            aps_len,
                            &aps_aux,
                            aps_aux_len,
                            &pending_cipher,
                            ZigbeeKeyType::DataKey,
                            Some(aps_originator_ieee),
                            aps_dec_buf.as_mut_slice(),
                        ))
                    } else {
                        None
                    };
                    if let Some(Ok((fc, len))) = pending_res {
                        let has_custom = self
                            .device_custom_link_key_ref(aps_originator_ieee)
                            .is_some();
                        (fc, len, ApsKeySource::PendingTclk, has_custom)
                    } else {
                        // Allow a factory-reset Zigbee 3.0 device whose verified TCLK is
                        // preserved in `self.devices` to re-pair ONLY on explicit unsecured join
                        // paths (`pending_join_timeouts`, armed by MAC Association and
                        // `UpdateDeviceStatus::StandardUnsecuredJoin`, NOT Trust Center Rejoin)
                        // when install-code policy is satisfied, strictly for
                        // `APS_CMD_REQUEST_KEY`.
                        let ic_key = self.install_code_keys.get(&aps_originator_ieee);
                        let allow_initial_fallback = self
                            .devices
                            .get(&aps_originator_ieee)
                            .is_some_and(|r| r.link_key.is_some())
                            && self
                                .pending_join_timeouts
                                .get(&aps_originator_ieee)
                                .is_some_and(|p| {
                                    now_us < p.deadline_us && p.device_short == src_addr
                                })
                            && (!self.join_uses_install_code_key || ic_key.is_some());
                        let initial_fallback = if allow_initial_fallback {
                            let res = if let Some(ic_key) = ic_key {
                                let ic_cipher = Aes128::new(ic_key);
                                decrypt_aps_command_payload_with_parsed_aux_cipher_into(
                                    nwk_payload,
                                    aps_len,
                                    &aps_aux,
                                    aps_aux_len,
                                    &ic_cipher,
                                    ZigbeeKeyType::DataKey,
                                    Some(aps_originator_ieee),
                                    aps_dec_buf.as_mut_slice(),
                                )
                            } else {
                                let data_cipher =
                                    Aes128::new(&crate::aps_zcl::ZIGBEE_ALLIANCE_09_KEY);
                                decrypt_aps_command_payload_with_parsed_aux_cipher_into(
                                    nwk_payload,
                                    aps_len,
                                    &aps_aux,
                                    aps_aux_len,
                                    &data_cipher,
                                    ZigbeeKeyType::DataKey,
                                    Some(aps_originator_ieee),
                                    aps_dec_buf.as_mut_slice(),
                                )
                            };
                            match res {
                                Ok((fc, len))
                                    if aps_dec_buf[..len].first() == Some(&APS_CMD_REQUEST_KEY) =>
                                {
                                    Some((fc, len))
                                }
                                _ => None,
                            }
                        } else {
                            None
                        };
                        if let Some((fc, len)) = initial_fallback {
                            (fc, len, ApsKeySource::InitialJoinKey, true)
                        } else {
                            let has_custom = self
                                .device_custom_link_key_ref(aps_originator_ieee)
                                .is_some();
                            let (diag_flags, ret_err) = match pending_res {
                                Some(Err(pend_err)) => {
                                    (0x80 | 3 | 0x10 | (u8::from(has_custom) << 5), pend_err)
                                }
                                _ => (0x80 | 3 | (u8::from(has_custom) << 5), err),
                            };
                            self.record_tclk_diag(
                                DIAG_APS_CMD_ERR,
                                diag_flags,
                                src_addr,
                                u16::from(aps.aps_counter),
                                now_us,
                            );
                            return Err(ret_err.into());
                        }
                    }
                }
            };
            let cmd_id = aps_dec_buf[..dec_len].first().copied().unwrap_or(0xFF);
            let is_tclk_cmd = matches!(cmd_id, APS_CMD_REQUEST_KEY | APS_CMD_VERIFY_KEY);
            let was_in_devices = self.devices.contains_key(&aps_originator_ieee);
            let prev_rx_fc_dirty_before_entry = self.rx_fc_dirty;
            let mut aps_fc_rollback: Option<(u32, bool, bool)> = None;
            let mut unique_key_strictly_fresh = false;
            if key_source == ApsKeySource::PendingTclk {
                verified_pending_aps_fc = Some(aps_fc);
            } else if key_source == ApsKeySource::DeviceKey {
                let prev_rx_fc_dirty = self.rx_fc_dirty;
                let Some(rec) = self.ensure_device_entry_mut(aps_originator_ieee) else {
                    self.record_tclk_diag(
                        DIAG_APS_CMD_ERR,
                        0x80 | 4,
                        src_addr,
                        (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                        now_us,
                    );
                    return Err(HostError::ApsZcl(ApsZclError::ReplayDetected));
                };
                if rec.has_aps_fc() && aps_fc <= rec.incoming_aps_fc {
                    if deferred_nwk_fc.is_none()
                        && aps_fc == rec.incoming_aps_fc
                        && aps.ack_request
                        && self.aps_dup_table.contains_with_security(
                            src_addr,
                            aps.aps_counter,
                            true,
                            now_us,
                        )
                    {
                        // Never suppress Request-Key / Verify-Key retries: re-dispatch so
                        // Transport-Key(TCLK) or Confirm-Key(SUCCESS) is re-transmitted.
                        if !is_tclk_cmd {
                            self.record_tclk_diag(
                                DIAG_APS_CMD_DUP,
                                0x03,
                                src_addr,
                                (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                                now_us,
                            );
                            self.maybe_enqueue_aps_ack(src_addr, aps, rx_ctx, now_us);
                            return Ok((
                                HostEvent::DuplicateApsFrame {
                                    src_addr,
                                    aps_counter: aps.aps_counter,
                                },
                                None,
                            ));
                        }
                    } else {
                        self.record_tclk_diag(
                            DIAG_APS_CMD_ERR,
                            0x80 | 5,
                            src_addr,
                            (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                            now_us,
                        );
                        return Err(HostError::ApsZcl(ApsZclError::ReplayDetected));
                    }
                } else {
                    unique_key_strictly_fresh = rec.has_aps_fc() && aps_fc > rec.incoming_aps_fc;
                    aps_fc_rollback =
                        Some((rec.incoming_aps_fc, rec.has_aps_fc(), prev_rx_fc_dirty));
                    rec.incoming_aps_fc = aps_fc;
                    rec.flags |= DEV_FLAG_HAS_APS_FC;
                    self.rx_fc_dirty = true;
                }
            }
            // Per Zigbee PRO `05-3474-23` §2.2.8.4.2 (PDF pp. 101-102), reject duplicate
            // APS commands unconditionally (including `ack_request == false`), except TCLK
            // `Request-Key`/`Verify-Key` retries which must re-dispatch and unique-key frames
            // with strictly increasing `aps_fc`.
            if !is_tclk_cmd
                && !unique_key_strictly_fresh
                && self.aps_dup_table.contains_with_security(
                    src_addr,
                    aps.aps_counter,
                    true,
                    now_us,
                )
            {
                self.rollback_aps_fc(
                    aps_originator_ieee,
                    was_in_devices,
                    prev_rx_fc_dirty_before_entry,
                    aps_fc_rollback,
                );
                self.record_tclk_diag(
                    DIAG_APS_CMD_DUP,
                    0x01,
                    src_addr,
                    (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                    now_us,
                );
                self.maybe_enqueue_aps_ack(src_addr, aps, rx_ctx, now_us);
                return Ok((
                    HostEvent::DuplicateApsFrame {
                        src_addr,
                        aps_counter: aps.aps_counter,
                    },
                    None,
                ));
            }
            let originator_was_known = self.install_code_keys.contains_key(&aps_originator_ieee)
                || if aps_originator_ieee == auth_src_ieee {
                    auth_src_was_known || auth_src_was_bound
                } else if nwk_header.src_ieee == Some(aps_originator_ieee) {
                    nwk_src_was_known
                } else {
                    self.is_known_joined_device(aps_originator_ieee)
                        || self.short_to_ieee.get(&src_addr) == Some(&aps_originator_ieee)
                };
            let res = match self.dispatch_aps_command_payload(
                nwk_header,
                was_relayed,
                aps,
                &aps_dec_buf[..dec_len],
                aps_originator_ieee,
                originator_was_known,
                key_source == ApsKeySource::InitialJoinKey,
                verified_pending_aps_fc,
                deferred_nwk_fc,
                rx_ctx,
                now_us,
            ) {
                Ok(res) => {
                    let is_ignored = matches!(res.0, HostEvent::IgnoredMacFrame(_));
                    match decide_aps_fc_rollback(has_custom_link_key, is_ignored, false) {
                        ApsFcPostAction::KeepAndInsertDup => {
                            self.aps_dup_table.check_and_insert_with_security(
                                src_addr,
                                aps.aps_counter,
                                true,
                                now_us,
                            );
                            return Ok(res);
                        }
                        ApsFcPostAction::Rollback => {
                            self.rollback_aps_fc(
                                aps_originator_ieee,
                                was_in_devices,
                                prev_rx_fc_dirty_before_entry,
                                aps_fc_rollback,
                            );
                            return Ok(res);
                        }
                        ApsFcPostAction::Keep => res,
                    }
                }
                Err(err @ HostError::MissingPendingTclk(_)) => {
                    self.record_tclk_diag(
                        DIAG_APS_CMD_ERR,
                        0x80 | 10,
                        src_addr,
                        (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                        now_us,
                    );
                    if decide_aps_fc_rollback(has_custom_link_key, false, true)
                        == ApsFcPostAction::Rollback
                    {
                        self.rollback_aps_fc(
                            aps_originator_ieee,
                            was_in_devices,
                            prev_rx_fc_dirty_before_entry,
                            aps_fc_rollback,
                        );
                    }
                    return Err(err);
                }
                Err(err) => {
                    if decide_aps_fc_rollback(has_custom_link_key, false, true)
                        == ApsFcPostAction::Rollback
                    {
                        self.rollback_aps_fc(
                            aps_originator_ieee,
                            was_in_devices,
                            prev_rx_fc_dirty_before_entry,
                            aps_fc_rollback,
                        );
                    }
                    if cmd_id != APS_CMD_UPDATE_DEVICE {
                        let code = Self::aps_cmd_err_code(&err);
                        self.record_tclk_diag(
                            DIAG_APS_CMD_ERR,
                            0x80 | code,
                            src_addr,
                            (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                            now_us,
                        );
                    }
                    return Err(err);
                }
            };
            // Re-anchor deferred NWK FC only after proving key possession via an
            // APS-secured command with strictly increasing incoming_aps_fc (`aps_fc_rollback.is_some()`).
            if aps_fc_rollback.is_some() {
                if let Some((fc_ieee, nwk_fc)) =
                    deferred_nwk_fc.filter(|&(ieee, _)| ieee == aps_originator_ieee)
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
                } else if was_relayed || auth_src_ieee != aps_originator_ieee {
                    let mut should_reset_nwk_fc = false;
                    let mut remove_entry = false;
                    if let Some(entry) = self
                        .pending_tc_rejoin_fc_reset
                        .get_mut(&aps_originator_ieee)
                    {
                        if entry.allow_fc_reset
                            && now_us.saturating_sub(entry.ts_us)
                                <= crate::host::PENDING_TC_REJOIN_FC_RESET_TTL_US
                        {
                            should_reset_nwk_fc = true;
                            if entry.tc_rejoin_new_short.is_some() {
                                entry.allow_fc_reset = false;
                            } else {
                                remove_entry = true;
                            }
                        }
                    }
                    if remove_entry {
                        self.pending_tc_rejoin_fc_reset.remove(&aps_originator_ieee);
                    }
                    if should_reset_nwk_fc {
                        if let Some(rec) = self.ensure_device_entry_mut(aps_originator_ieee) {
                            rec.incoming_nwk_fc = 0;
                            rec.flags &= !DEV_FLAG_HAS_NWK_FC;
                            self.rx_fc_dirty = true;
                        }
                        self.prev_nwk_incoming_fc.remove(&aps_originator_ieee);
                    }
                }
            }
            if has_custom_link_key && key_source == ApsKeySource::DeviceKey {
                self.promote_pending_tc_rejoin_new_short(aps_originator_ieee, src_addr, now_us);
            }
            self.aps_dup_table.check_and_insert_with_security(
                src_addr,
                aps.aps_counter,
                true,
                now_us,
            );
            Ok(res)
        } else {
            let cmd_id = nwk_payload[aps_len..].first().copied().unwrap_or(0xFF);
            let bypass_aps_dup = cmd_id == APS_CMD_REQUEST_KEY
                || (cmd_id == APS_CMD_VERIFY_KEY
                    && (self.has_active_pending_tclk(aps_originator_ieee, now_us)
                        || self
                            .pending_tclk_cmd_retries
                            .iter()
                            .any(|r| r.src_short == src_addr)
                        || self.last_confirm_keys.iter().any(|&(s, _, ts)| {
                            s == src_addr
                                && now_us.saturating_sub(ts)
                                    <= crate::host::VERIFY_KEY_RETRY_GRACE_US
                        })));
            if !bypass_aps_dup
                && self.aps_dup_table.contains_with_security(
                    src_addr,
                    aps.aps_counter,
                    false,
                    now_us,
                )
            {
                self.record_tclk_diag(
                    DIAG_APS_CMD_DUP,
                    0x00,
                    src_addr,
                    (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                    now_us,
                );
                self.maybe_enqueue_aps_ack(src_addr, aps, rx_ctx, now_us);
                return Ok((
                    HostEvent::DuplicateApsFrame {
                        src_addr,
                        aps_counter: aps.aps_counter,
                    },
                    None,
                ));
            }
            let originator_was_known = self.install_code_keys.contains_key(&aps_originator_ieee)
                || if aps_originator_ieee == auth_src_ieee {
                    auth_src_was_known || auth_src_was_bound
                } else if nwk_header.src_ieee == Some(aps_originator_ieee) {
                    nwk_src_was_known
                } else {
                    self.is_known_joined_device(aps_originator_ieee)
                        || self.short_to_ieee.get(&src_addr) == Some(&aps_originator_ieee)
                };
            let res = match self.dispatch_aps_command_payload(
                nwk_header,
                was_relayed,
                aps,
                &nwk_payload[aps_len..],
                aps_originator_ieee,
                originator_was_known,
                false,
                verified_pending_aps_fc,
                deferred_nwk_fc,
                rx_ctx,
                now_us,
            ) {
                Ok(res) => res,
                Err(err) => {
                    if cmd_id != APS_CMD_UPDATE_DEVICE {
                        let code = Self::aps_cmd_err_code(&err);
                        self.record_tclk_diag(
                            DIAG_APS_CMD_ERR,
                            code,
                            src_addr,
                            (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                            now_us,
                        );
                    }
                    return Err(err);
                }
            };
            let skip_dup_insert =
                cmd_id == APS_CMD_REQUEST_KEY || matches!(res.0, HostEvent::IgnoredMacFrame(_));
            if !skip_dup_insert {
                self.aps_dup_table.check_and_insert_with_security(
                    src_addr,
                    aps.aps_counter,
                    false,
                    now_us,
                );
            }
            Ok(res)
        }
    }

    #[inline]
    pub(in crate::host) fn aps_cmd_err_code(err: &HostError) -> u8 {
        match err {
            HostError::ApsZcl(ApsZclError::TooShort) => 6,
            HostError::ApsZcl(ApsZclError::Crypto(_)) => 7,
            HostError::ApsZcl(ApsZclError::InvalidDeliveryMode(_)) => 8,
            HostError::ApsZcl(ApsZclError::SecurityNotEnabled) => 9,
            HostError::MissingPendingTclk(_) => 10,
            _ => 11,
        }
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn dispatch_aps_command_payload(
        &mut self,
        nwk_header: &NwkHeader,
        was_relayed: bool,
        aps: &ApsHeader,
        cmd_payload: &[u8],
        aps_originator_ieee: u64,
        originator_was_known: bool,
        used_initial_join_key: bool,
        verified_pending_aps_fc: Option<u32>,
        deferred_nwk_fc: Option<(u64, u32)>,
        rx_ctx: crate::host::RxContext,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let cmd_id = *cmd_payload.first().ok_or(ApsZclError::TooShort)?;
        if verified_pending_aps_fc.is_some() && cmd_id != APS_CMD_VERIFY_KEY {
            return Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)));
        }
        match cmd_id {
            APS_CMD_UPDATE_DEVICE => {
                if aps.delivery_mode != ApsDeliveryMode::Unicast
                    || nwk_header.dst_addr != COORDINATOR_SHORT_ADDR
                {
                    return Err(HostError::ApsZcl(ApsZclError::InvalidDeliveryMode(
                        aps.delivery_mode as u8,
                    )));
                }
                if !originator_was_known {
                    return Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)));
                }
                let originator_has_unique_key = self
                    .device_custom_link_key_ref(aps_originator_ieee)
                    .is_some();
                if !aps.security && originator_has_unique_key {
                    return Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled));
                }
                let upd = UpdateDeviceCommand::parse(cmd_payload)?;
                // Zigbee PRO `05-3474-23` §4.4.1.3 Table 4-7 (p. 429) & §4.4.1.4 (p. 430):
                // Accept APS-encrypted or NWK-secured Update-Device from Global Link Key
                // (HA 1.2) routers even for Z3.0 children; `originator_has_unique_key => aps.security`
                // is enforced above and `update_device.rs` preserves verified TCLKs/FCs.
                let upd_status = upd.status;
                let event = self.handle_update_device_inner(
                    src_addr,
                    upd,
                    originator_has_unique_key,
                    was_relayed,
                    now_us,
                )?;
                let is_critical_update = matches!(
                    upd_status,
                    UpdateDeviceStatus::StandardUnsecuredJoin
                        | UpdateDeviceStatus::TrustCenterRejoin
                ) && originator_has_unique_key;
                if aps.security
                    && is_critical_update
                    && !matches!(event, HostEvent::IgnoredMacFrame(_))
                {
                    self.maybe_enqueue_aps_ack_critical(src_addr, aps, rx_ctx, now_us);
                } else {
                    self.maybe_enqueue_aps_ack(src_addr, aps, rx_ctx, now_us);
                }
                return Ok((event, None));
            }
            APS_CMD_REQUEST_KEY => {
                return self.handle_aps_request_key_cmd(
                    nwk_header,
                    aps,
                    cmd_payload,
                    aps_originator_ieee,
                    used_initial_join_key,
                    was_relayed,
                    rx_ctx,
                    now_us,
                );
            }
            APS_CMD_VERIFY_KEY => {
                return self.handle_aps_verify_key_cmd(
                    nwk_header,
                    aps,
                    cmd_payload,
                    aps_originator_ieee,
                    verified_pending_aps_fc,
                    deferred_nwk_fc,
                    was_relayed,
                    rx_ctx,
                    now_us,
                );
            }
            _ => {}
        }

        Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None))
    }

    #[cold]
    #[inline(never)]
    pub(in crate::host) fn build_remove_device_spinel_into(
        &mut self,
        parent_short: u16,
        parent_ieee: u64,
        target_ieee: u64,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let cmd = RemoveDeviceCommand { target_ieee };
        let aps_cnt = self.shaper.alloc_aps_counter();
        let aps_fc = self.alloc_aps_frame_counter()?;
        let mut parent_key = self.device_link_key(parent_ieee);
        let mut aps_buf = Zeroizing::new([0u8; 32]);
        let aps_res = build_remove_device_aps_into(
            &cmd,
            aps_cnt,
            aps_fc,
            self.config.ext_addr,
            &parent_key,
            aps_buf.as_mut_slice(),
        );
        parent_key.zeroize();
        let aps_len = aps_res?;
        self.build_encrypted_nwk_data_spinel_into(parent_short, true, &aps_buf[..aps_len], out)
    }

    /// Build a Spinel `IID 1` `StreamRaw` frame carrying an NWK+APS-encrypted APS `Remove-Device`
    /// (`0x07`) command addressed to `parent_short` requesting removal of `target_ieee`
    /// (`05-3474-23` §4.4.11.3, pp. 465–466; §4.4.1.3 Table 4-7, p. 429).
    #[cold]
    pub fn build_remove_device_spinel(
        &mut self,
        parent_short: u16,
        parent_ieee: u64,
        target_ieee: u64,
    ) -> Result<Vec<u8>, HostError> {
        let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
        let len = self.build_remove_device_spinel_into(
            parent_short,
            parent_ieee,
            target_ieee,
            &mut spinel_buf,
        )?;
        Ok(spinel_buf[..len].to_vec())
    }

    /// Build and enqueue an APS `Remove-Device` (`0x07`) command to `parent_short`.
    #[cold]
    pub fn enqueue_remove_device(
        &mut self,
        parent_short: u16,
        parent_ieee: u64,
        target_ieee: u64,
        now_us: u64,
    ) -> Result<(), HostError> {
        let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
        let len = self.build_remove_device_spinel_into(
            parent_short,
            parent_ieee,
            target_ieee,
            &mut spinel_buf,
        )?;
        self.enqueue_reply_spinel_slice(parent_short, &spinel_buf[..len], now_us);
        Ok(())
    }

    /// Enqueue a `Transport-Key` (Standard Network Key) command for network key distribution
    /// (`05-3474-23` §4.7.3.12.4, p. 522; §4.4.1.3 Table 4-7, p. 429):
    /// - Broadcast (`dst_addr >= 0xFFF8`, e.g. `0xFFFF` / `0xFFFD`): APS-unencrypted
    ///   (`delivery_mode = Broadcast, security = false, ack_request = false`) with
    ///   `dst_ieee = 0xFFFF_FFFF_FFFF_FFFF`, NWK-encrypted under the current active network key,
    ///   enqueued via the StormShaper broadcast queue (`enqueue_aps_broadcast`).
    /// - Unicast (`dst_addr < 0xFFF8`): APS-encrypted under the target device's Trust Center Link
    ///   Key (derived KTK) AND NWK-encrypted under the current active network key, enqueued via
    ///   `enqueue_reply_spinel_slice`.
    #[cold]
    pub fn enqueue_update_nwk_key(
        &mut self,
        dst_addr: u16,
        key_seq_num: u8,
        mut key: [u8; 16],
        now_us: u64,
    ) -> Result<(), HostError> {
        let key_z = Zeroizing::new(key);
        key.zeroize();
        if bool::from(key_z.ct_eq(&[0u8; 16])) {
            return Err(HostError::Nwk(NwkError::Crypto(CcmError::AuthFailed)));
        }
        if dst_addr >= 0xFFF8 {
            let bcast_dst =
                if dst_addr == 0xFFFF || dst_addr == NWK_BROADCAST_RX_ON_IDLE || dst_addr == 0xFFFC
                {
                    dst_addr
                } else {
                    NWK_BROADCAST_RX_ON_IDLE
                };
            let cmd = TransportKeyCommand {
                network_key: *key_z,
                key_seq_num,
                dst_ieee: u64::MAX,
                src_ieee: self.config.ext_addr,
            };
            let aps_cnt = self.shaper.alloc_aps_counter();
            let mut hdr = ApsHeader::command(aps_cnt, false, false);
            hdr.delivery_mode = ApsDeliveryMode::Broadcast;
            let mut hdr_buf = [0u8; 2];
            let hdr_len = hdr.encode_into(&mut hdr_buf);
            let cmd_bytes = Zeroizing::new(cmd.encode());
            let mut aps_bytes = Vec::with_capacity(hdr_len + cmd_bytes.len());
            aps_bytes.extend_from_slice(&hdr_buf[..hdr_len]);
            aps_bytes.extend_from_slice(&cmd_bytes[..]);
            // `enqueue_aps_broadcast` / `BroadcastTx::drop` zeroizes `aps_bytes` on rejection or drop.
            if !self.enqueue_aps_broadcast(bcast_dst, 30, aps_bytes) {
                return Err(HostError::Frame(FrameError::BufferTooSmall));
            }
            Ok(())
        } else {
            let dst_ieee = self
                .short_to_ieee
                .get(&dst_addr)
                .copied()
                .ok_or(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)))?;
            let cmd = TransportKeyCommand {
                network_key: *key_z,
                key_seq_num,
                dst_ieee,
                src_ieee: self.config.ext_addr,
            };
            let aps_cnt = self.shaper.alloc_aps_counter();
            let aps_fc = self.alloc_aps_frame_counter()?;
            let mut link_key = Zeroizing::new(self.device_link_key(dst_ieee));
            let mut aps_buf = Zeroizing::new([0u8; 64]);
            let aps_len = build_transport_key_aps_into(
                &cmd,
                aps_cnt,
                aps_fc,
                &link_key,
                aps_buf.as_mut_slice(),
            )?;
            link_key.zeroize();
            let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
            let len = self.build_encrypted_nwk_data_spinel_into(
                dst_addr,
                true,
                &aps_buf[..aps_len],
                &mut spinel_buf,
            )?;
            self.enqueue_reply_spinel_slice(dst_addr, &spinel_buf[..len], now_us);
            Ok(())
        }
    }

    /// Build a Spinel `IID 1` `StreamRaw` frame carrying an NWK-encrypted broadcast (`0xFFFD`)
    /// APS `Switch-Key` (`0x09`) command announcing `key_seq_num` (`05-3474-23` §4.4.11.5 p. 467,
    /// §4.4.1.3 Table 4-7 p. 429, §4.7.3.12.5 p. 523).
    #[cold]
    pub fn build_switch_key_broadcast_spinel(
        &mut self,
        key_seq_num: u8,
    ) -> Result<Vec<u8>, HostError> {
        let aps_cnt = self.shaper.alloc_aps_counter();
        let mut aps_buf = [0u8; 4];
        let aps_len = build_switch_key_aps_into(
            &SwitchKeyCommand { key_seq_num },
            aps_cnt,
            true,
            &mut aps_buf,
        );
        let mut out = [0u8; MAX_PSDU_LEN + 8];
        let len = self.build_broadcast_parts_spinel_into(
            NWK_BROADCAST_RX_ON_IDLE,
            30,
            false,
            &aps_buf[..aps_len],
            self.last_tick_us,
            false,
            &mut out,
        )?;
        Ok(out[..len].to_vec())
    }

    /// Enqueue a rate-limited broadcast (`0xFFFD`) APS `Switch-Key` (`0x09`) command through
    /// the StormShaper broadcast queue.
    #[cold]
    pub fn enqueue_switch_key_broadcast(&mut self, key_seq_num: u8) -> bool {
        let aps_cnt = self.shaper.alloc_aps_counter();
        let aps_bytes = build_switch_key_aps(&SwitchKeyCommand { key_seq_num }, aps_cnt, true);
        self.enqueue_aps_broadcast(NWK_BROADCAST_RX_ON_IDLE, 30, aps_bytes)
    }

    /// Validate preconditions for rotating the active Zigbee Network Key without mutating host
    /// state: `new_key_seq_num` must differ from the active sequence number, and `new_key` must
    /// be non-zero and distinct from both the active and previous network keys.
    #[cold]
    pub fn validate_network_key_rotation(
        &self,
        new_key: &[u8; 16],
        new_key_seq_num: u8,
    ) -> Result<(), HostError> {
        if new_key_seq_num == self.config.network_key_seq_num {
            return Err(HostError::Nwk(NwkError::InvalidKeySeqNum(new_key_seq_num)));
        }
        let is_zero = bool::from(new_key.ct_eq(&[0u8; 16]));
        let matches_active = bool::from(new_key.ct_eq(&self.config.network_key));
        let matches_prev = self
            .prev_network_key
            .as_deref()
            .is_some_and(|(_, prev_key, _)| bool::from(new_key.ct_eq(&**prev_key)));
        if is_zero || matches_active || matches_prev {
            return Err(HostError::Nwk(NwkError::Crypto(CcmError::AuthFailed)));
        }
        Ok(())
    }

    /// Rotate the active Zigbee Network Key (`05-3474-23` §4.7.3.12.5–4.7.3.12.6, p. 523):
    /// 1. Builds and returns a broadcast APS `Switch-Key(new_key_seq_num)` Spinel frame encrypted
    ///    under the **old** active network key so devices can decrypt it and switch.
    /// 2. Retains the previous `(seq_num, key, cipher)` for incoming NWK decryption fallback
    ///    during the transition window (never used for outbound frames).
    /// 3. Activates `new_key` / `new_key_seq_num`, resets outgoing `nwk_frame_counter = 1`, and
    ///    resets per-device `incoming_nwk_fc = 0` for the new key space.
    #[cold]
    pub fn rotate_network_key(
        &mut self,
        mut new_key: [u8; 16],
        new_key_seq_num: u8,
    ) -> Result<Vec<u8>, HostError> {
        let new_key_z = Zeroizing::new(new_key);
        new_key.zeroize();
        let new_key = new_key_z;
        self.validate_network_key_rotation(&new_key, new_key_seq_num)?;
        let switch_frame = self.build_switch_key_broadcast_spinel(new_key_seq_num)?;
        let old_seq = self.config.network_key_seq_num;
        let old_key = Zeroizing::new(self.config.network_key);
        let old_cipher = core::mem::replace(&mut self.nwk_cipher, Aes128::new(&new_key));
        self.prev_network_key = Some(Box::new((old_seq, old_key, old_cipher)));
        self.config.network_key = *new_key;
        self.config.network_key_seq_num = new_key_seq_num;
        self.pending_passive_acks.clear();
        self.delayed_broadcast_relays.clear();
        self.nwk_frame_counter = 1;
        self.prev_nwk_incoming_fc.clear();
        for (&ieee, rec) in &mut self.devices {
            if rec.has_nwk_fc() {
                self.prev_nwk_incoming_fc.insert(ieee, rec.incoming_nwk_fc);
            }
            rec.incoming_nwk_fc = 0;
            rec.flags &= !DEV_FLAG_HAS_NWK_FC;
        }
        self.rx_fc_dirty = true;
        Ok(switch_frame)
    }

    /// Explicitly stage a previous network key for incoming NWK decryption fallback during
    /// key rotation (`05-3474-23` §4.7.3.12.6, p. 523).
    #[cold]
    pub fn set_previous_network_key(&mut self, prev_key_seq_num: u8, mut prev_key: [u8; 16]) {
        let prev_key_z = Zeroizing::new(prev_key);
        prev_key.zeroize();
        if prev_key_seq_num == self.config.network_key_seq_num
            || bool::from(prev_key_z.ct_eq(&[0u8; 16]))
        {
            return;
        }
        let cipher = Aes128::new(&prev_key_z);
        self.prev_network_key = Some(Box::new((prev_key_seq_num, prev_key_z, cipher)));
        self.prev_nwk_incoming_fc.clear();
    }

    /// Clear and zeroize the previous network key fallback once the rotation transition window ends.
    #[cold]
    pub fn clear_previous_network_key(&mut self) {
        self.prev_network_key = None;
        self.prev_nwk_incoming_fc.clear();
    }

    /// Return whether `allowRejoinsWithWellKnownKey` (`05-3474-23` §4.7.3) is enabled.
    pub fn allow_rejoins_with_well_known_key(&self) -> bool {
        self.config.allow_rejoins_with_well_known_key
    }

    /// Configure `allowRejoinsWithWellKnownKey` (`05-3474-23` §4.7.3).
    pub fn set_allow_rejoins_with_well_known_key(&mut self, allow: bool) {
        self.config.allow_rejoins_with_well_known_key = allow;
    }
}

#[cfg(all(test, feature = "radio-spinel"))]
mod tests {
    use super::*;
    use crate::host::ZigbeeHostConfig;

    #[test]
    fn update_device_requires_known_originator_ieee() {
        let cfg = ZigbeeHostConfig::new(0x1A62, 0x0012_4B00_0000_0001, [0x11; 16], 15);
        let mut host = ZigbeeHost::new(cfg);

        let router_short = 0x2400;
        let unknown_ieee = 0x0015_8D00_DEAD_0001;
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: router_short,
            radius: 10,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: Some(unknown_ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        let aps_hdr = ApsHeader::command(1, false, false);
        let upd = UpdateDeviceCommand {
            device_ieee: 0x0015_8D00_7777_0001,
            device_short: 0x2401,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        };
        let payload = upd.encode();

        // Unknown originator (not in devices and not bound in short_to_ieee) -> rejected!
        assert_eq!(
            host.dispatch_aps_command_payload(
                &nwk_hdr,
                false,
                &aps_hdr,
                &payload,
                unknown_ieee,
                false,
                false,
                None,
                None,
                crate::host::RxContext {
                    mac_src_ok: true,
                    auth_known_or_bound: false,
                },
                1_000,
            ),
            Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)))
        );

        // Once bound via short_to_ieee / devices and permit_join is open, legitimate router is accepted.
        assert!(host.bind_short_to_ieee(router_short, unknown_ieee));
        host.permit_join(60, 1_000);
        assert!(matches!(
            host.dispatch_aps_command_payload(
                &nwk_hdr,
                false,
                &aps_hdr,
                &payload,
                unknown_ieee,
                true,
                false,
                None,
                None,
                crate::host::RxContext {
                    mac_src_ok: true,
                    auth_known_or_bound: true,
                },
                2_000,
            ),
            Ok((HostEvent::UpdateDevice { parent_short, .. }, None)) if parent_short == router_short
        ));
    }

    #[test]
    fn decide_aps_fc_rollback_matrix() {
        // Custom/unique link key: NEVER roll back incoming_aps_fc (05-3474-23 §4.4.1.2).
        assert_eq!(
            decide_aps_fc_rollback(true, false, false),
            ApsFcPostAction::Keep
        );
        assert_eq!(
            decide_aps_fc_rollback(true, false, true),
            ApsFcPostAction::Keep
        );
        assert_eq!(
            decide_aps_fc_rollback(true, true, false),
            ApsFcPostAction::KeepAndInsertDup
        );
        // Well-known/global key: roll back on IgnoredMacFrame or Err, keep on Ok.
        assert_eq!(
            decide_aps_fc_rollback(false, false, false),
            ApsFcPostAction::Keep
        );
        assert_eq!(
            decide_aps_fc_rollback(false, false, true),
            ApsFcPostAction::Rollback
        );
        assert_eq!(
            decide_aps_fc_rollback(false, true, false),
            ApsFcPostAction::Rollback
        );
    }

    #[test]
    fn enqueue_update_nwk_key_broadcast_unicast_and_rejections() {
        use crate::aps_zcl::{parse_transport_key_aps, ApsFrameType};
        use crate::nwk::decrypt_nwk_frame;
        use ieee802154_core::frame::parse_frame;
        use ieee802154_core::spinel::decode_spinel_frame;

        let active_key = [0x11; 16];
        let new_key = [0x22; 16];
        let coord_ieee = 0x0012_4B00_0000_0001;
        let cfg = ZigbeeHostConfig::new(0x1A62, coord_ieee, active_key, 15);
        let mut host = ZigbeeHost::new(cfg);

        // Zero key must be rejected.
        assert!(host
            .enqueue_update_nwk_key(NWK_BROADCAST_RX_ON_IDLE, 1, [0u8; 16], 1_000)
            .is_err());

        // Unknown unicast destination must be rejected.
        assert!(host
            .enqueue_update_nwk_key(0x2345, 1, new_key, 1_000)
            .is_err());

        // Broadcast update: NWK-encrypted, APS-unencrypted Transport-Key(Standard NWK Key).
        host.enqueue_update_nwk_key(0xFFFF, 2, new_key, 2_000)
            .expect("broadcast update_nwk_key");
        let frames = host.tick(2_000);
        assert_eq!(frames.len(), 1);
        let sp = decode_spinel_frame(&frames[0]).expect("spinel");
        let mac = parse_frame(sp.payload).expect("mac");
        let dec =
            decrypt_nwk_frame(mac.payload, &active_key, Some(coord_ieee)).expect("nwk decrypt");
        assert_eq!(dec.header.dst_addr, 0xFFFF);
        let (aps_hdr, aps_len) = ApsHeader::parse(&dec.payload).expect("aps hdr");
        assert_eq!(aps_hdr.frame_type, ApsFrameType::Command);
        assert_eq!(aps_hdr.delivery_mode, ApsDeliveryMode::Broadcast);
        assert!(!aps_hdr.security);
        let cmd = TransportKeyCommand::parse(&dec.payload[aps_len..]).expect("transport key");
        assert_eq!(cmd.network_key, new_key);
        assert_eq!(cmd.key_seq_num, 2);
        assert_eq!(cmd.dst_ieee, u64::MAX);
        assert_eq!(cmd.src_ieee, coord_ieee);

        // Unicast update: NWK-encrypted AND APS-encrypted under device's verified TCLK.
        let dev_short = 0x3456;
        let dev_ieee = 0x0015_8D00_0000_3456;
        let dev_tclk = [0x77; 16];
        host.import_backup_device(dev_short, dev_ieee, Some(dev_tclk));
        host.enqueue_update_nwk_key(dev_short, 3, new_key, 3_000)
            .expect("unicast update_nwk_key");
        let uframes = host.tick(3_000);
        assert_eq!(uframes.len(), 1);
        let usp = decode_spinel_frame(&uframes[0]).expect("spinel");
        let umac = parse_frame(usp.payload).expect("mac");
        let udec =
            decrypt_nwk_frame(umac.payload, &active_key, Some(coord_ieee)).expect("nwk decrypt");
        assert_eq!(udec.header.dst_addr, dev_short);
        let (uaps_hdr, _aps_fc, ucmd) =
            parse_transport_key_aps(&udec.payload, &dev_tclk, Some(coord_ieee))
                .expect("aps decrypt under device TCLK");
        assert!(uaps_hdr.security);
        assert_eq!(ucmd.network_key, new_key);
        assert_eq!(ucmd.key_seq_num, 3);
        assert_eq!(ucmd.dst_ieee, dev_ieee);
        assert_eq!(ucmd.src_ieee, coord_ieee);
    }

    #[test]
    fn tr_r4_rotate_network_key_updates_last_coord_bcast_us_from_last_tick() {
        let cfg = ZigbeeHostConfig::new(0x1A62, 0x0012_4B00_0000_0001, [0x11; 16], 15);
        let mut host = ZigbeeHost::new(cfg);

        let now_us = 5_000_000u64;
        let _ = host.tick(now_us);
        assert_eq!(host.last_tick_us, now_us);

        let _switch_frame = host
            .rotate_network_key([0x22; 16], 1)
            .expect("rotate_network_key must succeed");
        assert_eq!(
            host.last_coord_bcast_us,
            Some(now_us),
            "rotate_network_key must record last_tick_us, not 0, in last_coord_bcast_us"
        );
    }
}
