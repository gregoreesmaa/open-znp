// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zigbee Device Profile (ZDP) & Zigbee Device Objects (ZDO) (`05-3474-23` §2.4–2.5,
//! `docs/SPEC_INDEX.md` #1):
//! - Top-level ZDO server dispatch and reply builders.
//! - Submodules: `discovery`, `descriptors`, `mgmt`.

mod descriptors;
mod discovery;
mod mgmt;

#[allow(unused_imports)]
pub(crate) use self::discovery::{
    validate_device_annce_update, DeviceAnnceDecision, DeviceAnnceValidationInput,
};

use ieee802154_core::frame::{Addr, FrameType};

use crate::aps_zcl::{
    ApsDeliveryMode, ApsHeader, ApsZclError, ZDO_ACTIVE_EP_REQ, ZDO_DEVICE_ANNCE,
    ZDO_IEEE_ADDR_REQ, ZDO_MATCH_DESC_REQ, ZDO_MGMT_LQI_REQ, ZDO_MGMT_RTG_REQ, ZDO_NODE_DESC_REQ,
    ZDO_NWK_ADDR_REQ, ZDO_PARENT_ANNCE, ZDO_POWER_DESC_REQ, ZDO_SIMPLE_DESC_REQ,
    ZDO_STATUS_NOT_SUPPORTED,
};
use crate::host::{HostError, HostEvent, RxApsMeta, ZigbeeHost, COORDINATOR_SHORT_ADDR};
use crate::nwk::{DeviceType, NwkHeader};

#[inline]
pub(super) fn zdo_reply_result(
    replied: bool,
    src_addr: u16,
    cluster_id: u16,
    tsn: u8,
) -> Result<Option<(HostEvent, Option<RxApsMeta>)>, HostError> {
    Ok(Some((
        if replied {
            HostEvent::ZdoRequestReplied {
                src_addr,
                cluster_id,
                tsn,
            }
        } else {
            HostEvent::IgnoredMacFrame(FrameType::Data)
        },
        None,
    )))
}

impl ZigbeeHost {
    #[inline]
    pub(in crate::host) fn build_zdo_reply_spinel(
        &mut self,
        rx_ctx: crate::host::RxContext,
        src_addr: u16,
        rsp_cluster: u16,
        now_us: u64,
        encode_body: impl FnOnce(&Self, &mut [u8]) -> Result<usize, ApsZclError>,
    ) -> bool {
        let mut encode_once = Some(encode_body);
        self.build_zdo_reply_spinel_inner(
            rx_ctx,
            src_addr,
            rsp_cluster,
            None,
            now_us,
            &mut |host, buf| {
                let f = encode_once.take().ok_or(ApsZclError::TooShort)?;
                f(host, buf)
            },
        )
    }

    #[inline]
    fn build_zdo_reply_spinel_with_direct_pjt(
        &mut self,
        rx_ctx: crate::host::RxContext,
        src_addr: u16,
        rsp_cluster: u16,
        direct_pjt: Option<(u64, crate::host::PendingJoinTimeout)>,
        now_us: u64,
        encode_body: impl FnOnce(&Self, &mut [u8]) -> Result<usize, ApsZclError>,
    ) -> bool {
        let mut encode_once = Some(encode_body);
        self.build_zdo_reply_spinel_inner(
            rx_ctx,
            src_addr,
            rsp_cluster,
            direct_pjt,
            now_us,
            &mut |host, buf| {
                let f = encode_once.take().ok_or(ApsZclError::TooShort)?;
                f(host, buf)
            },
        )
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::type_complexity)]
    fn build_zdo_reply_spinel_inner(
        &mut self,
        rx_ctx: crate::host::RxContext,
        src_addr: u16,
        rsp_cluster: u16,
        direct_pjt: Option<(u64, crate::host::PendingJoinTimeout)>,
        now_us: u64,
        encode_body: &mut dyn FnMut(&Self, &mut [u8]) -> Result<usize, ApsZclError>,
    ) -> bool {
        if !rx_ctx.mac_src_ok || src_addr == COORDINATOR_SHORT_ADDR || src_addr >= 0xFFF8 {
            return false;
        }
        const ZDO_REPLY_WINDOW_US: u64 = 1_000_000;
        const ZDO_REPLY_MAX_PER_SEC: u8 = 32;
        let is_sleepy_direct_pjt =
            direct_pjt.is_some_and(|(_, p)| p.is_direct_end_device && !p.rx_on_when_idle);
        if !is_sleepy_direct_pjt
            && self.immediate_tx.len() >= crate::host::MAX_IMMEDIATE_TX.saturating_sub(8)
        {
            return false;
        }
        if now_us.saturating_sub(self.zdo_reply_window_start_us) >= ZDO_REPLY_WINDOW_US {
            self.zdo_reply_window_start_us = now_us;
            self.zdo_reply_window_count = 0;
        }
        if self.zdo_reply_window_count >= ZDO_REPLY_MAX_PER_SEC {
            return false;
        }
        let aps_cnt = self.shaper.alloc_aps_counter();
        let mut buf = [0u8; 96];
        let Ok(hdr_len) = ApsHeader::zdo(ApsDeliveryMode::Unicast, rsp_cluster, aps_cnt, true)
            .try_encode_into(&mut buf)
        else {
            return false;
        };
        let max_body = self
            .max_unicast_payload_len_with_options(src_addr, direct_pjt.is_some())
            .min(buf.len().saturating_sub(hdr_len));
        let Ok(body_len) = encode_body(self, &mut buf[hdr_len..hdr_len + max_body]) else {
            return false;
        };
        let mut spinel_buf = [0u8; 3 + ieee802154_core::frame::MAX_PSDU_LEN];
        let built = if direct_pjt.is_some() {
            self.build_encrypted_nwk_data_spinel_direct_into(
                src_addr,
                true,
                &buf[..hdr_len + body_len],
                &mut spinel_buf,
            )
        } else {
            self.build_encrypted_nwk_data_spinel_into(
                src_addr,
                true,
                &buf[..hdr_len + body_len],
                &mut spinel_buf,
            )
        };
        if let Ok(len) = built {
            self.zdo_reply_window_count = self.zdo_reply_window_count.saturating_add(1);
            if let Some((ieee, pjt)) = direct_pjt {
                if pjt.is_direct_end_device && !pjt.rx_on_when_idle {
                    let is_denied = !self.end_device_children.contains(&ieee);
                    return self.enqueue_direct_pjt_indirect_spinel(
                        ieee,
                        spinel_buf[..len].to_vec(),
                        now_us,
                        is_denied,
                    );
                } else {
                    self.enqueue_reply_spinel_slice(src_addr, &spinel_buf[..len], now_us);
                }
            } else {
                self.enqueue_reply_spinel_slice(src_addr, &spinel_buf[..len], now_us);
            }
            true
        } else {
            false
        }
    }

    #[cold]
    #[inline(never)]
    pub(in crate::host) fn collect_assoc_dev_page(
        &self,
        target_nwk: u16,
        start_index: u8,
    ) -> (u8, [u16; 20], usize) {
        let mut page = [0u16; 20];
        if target_nwk != COORDINATOR_SHORT_ADDR {
            return (0, page, 0);
        }
        // Sort EndDevice neighbor short addresses ascending on the stack for deterministic
        // pagination (`NeighborTable` is `FxHashMap`-backed, so iteration order is unsorted).
        let mut sorted = [0u16; crate::nwk::MAX_NEIGHBORS];
        let mut total = 0usize;
        for n in self.neighbors.iter() {
            if n.device_type == DeviceType::EndDevice && total < sorted.len() {
                sorted[total] = n.short_addr;
                total += 1;
            }
        }
        sorted[..total].sort_unstable();
        let start = usize::from(start_index);
        let mut count = 0usize;
        for &short in sorted[..total].iter().skip(start).take(page.len()) {
            page[count] = short;
            count += 1;
        }
        (count as u8, page, count)
    }

    /// Dispatch a ZDO (`PROFILE_ZDO`) APS Data payload (`05-3474-23` §2.4–2.5).
    /// Returns `Ok(Some(...))` if handled by the coordinator ZDO server, or `Ok(None)`
    /// to fall through to generic `HostEvent::ApsData` delivery.
    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn dispatch_zdo_data_payload(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        auth_src_ieee: u64,
        aps: &ApsHeader,
        aps_payload: &[u8],
        had_pending_tc_rejoin: bool,
        rx_ctx: crate::host::RxContext,
        now_us: u64,
        incoming_cost: u8,
        lqi: u8,
    ) -> Result<Option<(HostEvent, Option<RxApsMeta>)>, HostError> {
        let src_addr = nwk_header.src_addr;
        let is_broadcast =
            nwk_header.dst_addr >= 0xFFF8 || aps.delivery_mode == ApsDeliveryMode::Broadcast;
        match aps.cluster_id {
            Some(ZDO_DEVICE_ANNCE) => {
                return self.handle_zdo_device_annce(
                    nwk_header,
                    mac_src,
                    auth_src_ieee,
                    aps_payload,
                    had_pending_tc_rejoin,
                    now_us,
                    incoming_cost,
                    lqi,
                    src_addr,
                );
            }
            Some(ZDO_NODE_DESC_REQ) => {
                return self.handle_zdo_node_desc_req(
                    mac_src,
                    auth_src_ieee,
                    aps,
                    aps_payload,
                    rx_ctx,
                    now_us,
                    src_addr,
                    is_broadcast,
                );
            }
            Some(ZDO_ACTIVE_EP_REQ) => {
                return self.handle_zdo_active_ep_req(
                    aps_payload,
                    rx_ctx,
                    now_us,
                    src_addr,
                    is_broadcast,
                );
            }
            Some(ZDO_MATCH_DESC_REQ) => {
                return self.handle_zdo_match_desc_req(
                    aps_payload,
                    rx_ctx,
                    now_us,
                    src_addr,
                    is_broadcast,
                );
            }
            Some(ZDO_NWK_ADDR_REQ) => {
                return self.handle_zdo_nwk_addr_req(
                    aps_payload,
                    rx_ctx,
                    now_us,
                    src_addr,
                    is_broadcast,
                );
            }
            Some(ZDO_IEEE_ADDR_REQ) => {
                return self.handle_zdo_ieee_addr_req(
                    aps_payload,
                    rx_ctx,
                    now_us,
                    src_addr,
                    is_broadcast,
                );
            }
            Some(ZDO_PARENT_ANNCE) => {
                return self.handle_zdo_parent_annce(aps_payload, rx_ctx, now_us, src_addr);
            }
            Some(ZDO_POWER_DESC_REQ) => {
                return self.handle_zdo_power_desc_req(
                    aps_payload,
                    rx_ctx,
                    now_us,
                    src_addr,
                    is_broadcast,
                );
            }
            Some(ZDO_SIMPLE_DESC_REQ) => {
                return self.handle_zdo_simple_desc_req(
                    aps_payload,
                    rx_ctx,
                    now_us,
                    src_addr,
                    is_broadcast,
                );
            }
            Some(ZDO_MGMT_LQI_REQ) if !is_broadcast => {
                return self.handle_zdo_mgmt_lqi_req(aps_payload, rx_ctx, now_us, lqi, src_addr);
            }
            Some(ZDO_MGMT_RTG_REQ) if !is_broadcast => {
                return self.handle_zdo_mgmt_rtg_req(aps_payload, rx_ctx, now_us, src_addr);
            }
            Some(0x0015) => {
                return self.handle_zdo_system_server_discovery_req(
                    aps_payload,
                    rx_ctx,
                    now_us,
                    src_addr,
                );
            }
            Some(cluster_id @ (0x0010 | 0x0011 | 0x0014))
                if !is_broadcast && aps_payload.len() >= 3 =>
            {
                let tsn = aps_payload[0];
                let nwk_lo = aps_payload[1];
                let nwk_hi = aps_payload[2];
                let has_len_byte = matches!(cluster_id, 0x0010 | 0x0011);
                let rsp_len = if has_len_byte { 5 } else { 4 };
                let replied = self.build_zdo_reply_spinel(
                    rx_ctx,
                    src_addr,
                    cluster_id | 0x8000,
                    now_us,
                    |_, buf| {
                        if buf.len() < rsp_len {
                            return Err(ApsZclError::BufferTooSmall);
                        }
                        buf[0] = tsn;
                        buf[1] = ZDO_STATUS_NOT_SUPPORTED;
                        buf[2] = nwk_lo;
                        buf[3] = nwk_hi;
                        if has_len_byte {
                            buf[4] = 0x00;
                        }
                        Ok(rsp_len)
                    },
                );
                return zdo_reply_result(replied, src_addr, cluster_id, tsn);
            }
            Some(cluster_id) if !is_broadcast && cluster_id < 0x8000 && !aps_payload.is_empty() => {
                let tsn = aps_payload[0];
                let replied = self.build_zdo_reply_spinel(
                    rx_ctx,
                    src_addr,
                    cluster_id | 0x8000,
                    now_us,
                    |_, buf| {
                        if buf.len() < 2 {
                            return Err(ApsZclError::BufferTooSmall);
                        }
                        buf[0] = tsn;
                        buf[1] = ZDO_STATUS_NOT_SUPPORTED;
                        Ok(2)
                    },
                );
                return zdo_reply_result(replied, src_addr, cluster_id, tsn);
            }
            _ => {}
        }

        Ok(None)
    }
}
