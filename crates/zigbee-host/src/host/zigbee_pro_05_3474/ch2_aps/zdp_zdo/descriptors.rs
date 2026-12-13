//! ZDO Descriptor Queries (`05-3474-23` §2.4.3.1):
//! `Node_Desc`, `Power_Desc`, `Simple_Desc`, `Active_EP`, and `Match_Desc`.

use ieee802154_core::frame::{Addr, FrameType};

use crate::aps_zcl::{
    parse_active_ep_req, parse_match_desc_req_header, parse_node_desc_req, parse_power_desc_req,
    parse_simple_desc_req, ActiveEpRsp, ApsHeader, ApsZclError, NodeDescRsp, PowerDescRsp,
    SimpleDescRsp, SimpleDescriptor, PROFILE_HA, ZDO_ACTIVE_EP_REQ, ZDO_ACTIVE_EP_RSP,
    ZDO_MATCH_DESC_REQ, ZDO_MATCH_DESC_RSP, ZDO_NODE_DESC_REQ, ZDO_NODE_DESC_RSP,
    ZDO_POWER_DESC_REQ, ZDO_POWER_DESC_RSP, ZDO_SIMPLE_DESC_REQ, ZDO_SIMPLE_DESC_RSP,
    ZDO_STATUS_DEVICE_NOT_FOUND, ZDO_STATUS_INVALID_EP, ZDO_STATUS_NOT_ACTIVE,
    ZDO_STATUS_NO_DESCRIPTOR, ZDO_STATUS_SUCCESS,
};
use crate::host::bdb_13_0402::sec10_tclk::DIAG_NODE_DESC_REQ0;
use crate::host::{
    HostError, HostEvent, RxApsMeta, RxContext, ZigbeeHost, COORDINATOR_SHORT_ADDR,
    MAX_LOCAL_ENDPOINTS,
};
use crate::nwk::{NWK_BROADCAST_ALL, NWK_BROADCAST_ROUTERS, NWK_BROADCAST_RX_ON_IDLE};

impl ZigbeeHost {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_zdo_node_desc_req(
        &mut self,
        mac_src: Addr,
        auth_src_ieee: u64,
        aps: &ApsHeader,
        aps_payload: &[u8],
        rx_ctx: RxContext,
        now_us: u64,
        src_addr: u16,
        is_broadcast: bool,
    ) -> Result<Option<(HostEvent, Option<RxApsMeta>)>, HostError> {
        let (tsn, nwk_addr) = parse_node_desc_req(aps_payload)?;
        if nwk_addr == COORDINATOR_SHORT_ADDR {
            self.record_tclk_diag(
                DIAG_NODE_DESC_REQ0,
                aps.aps_counter,
                src_addr,
                u16::from(tsn),
                now_us,
            );
            let direct_pjt = self
                .direct_pending_join_reply_target(src_addr, mac_src, auth_src_ieee, now_us)
                .map(|pjt| (auth_src_ieee, pjt));
            let rsp_bytes = NodeDescRsp::coordinator_z30(tsn, 0x0000).encode();
            let replied = self.build_zdo_reply_spinel_with_direct_pjt(
                rx_ctx,
                src_addr,
                ZDO_NODE_DESC_RSP,
                direct_pjt,
                now_us,
                |_, buf| {
                    if buf.len() < rsp_bytes.len() {
                        return Err(ApsZclError::BufferTooSmall);
                    }
                    buf[..rsp_bytes.len()].copy_from_slice(&rsp_bytes);
                    Ok(rsp_bytes.len())
                },
            );
            return Ok(Some((
                if replied {
                    HostEvent::ZdoRequestReplied {
                        src_addr,
                        cluster_id: ZDO_NODE_DESC_REQ,
                        tsn,
                    }
                } else {
                    HostEvent::IgnoredMacFrame(FrameType::Data)
                },
                None,
            )));
        } else if !is_broadcast {
            let status = self.zdo_non_coord_desc_status(nwk_addr);
            let replied = self.build_zdo_reply_spinel(
                rx_ctx,
                src_addr,
                ZDO_NODE_DESC_RSP,
                now_us,
                |_, buf| {
                    if buf.len() < 4 {
                        return Err(ApsZclError::BufferTooSmall);
                    }
                    buf[0] = tsn;
                    buf[1] = status;
                    buf[2..4].copy_from_slice(&nwk_addr.to_le_bytes());
                    Ok(4)
                },
            );
            return Ok(Some((
                if replied {
                    HostEvent::ZdoRequestReplied {
                        src_addr,
                        cluster_id: ZDO_NODE_DESC_REQ,
                        tsn,
                    }
                } else {
                    HostEvent::IgnoredMacFrame(FrameType::Data)
                },
                None,
            )));
        }
        Ok(None)
    }

    pub(super) fn handle_zdo_active_ep_req(
        &mut self,
        aps_payload: &[u8],
        rx_ctx: RxContext,
        now_us: u64,
        src_addr: u16,
        is_broadcast: bool,
    ) -> Result<Option<(HostEvent, Option<RxApsMeta>)>, HostError> {
        let (tsn, nwk_addr) = parse_active_ep_req(aps_payload)?;
        if nwk_addr == COORDINATOR_SHORT_ADDR {
            let mut ep_buf = [0u8; MAX_LOCAL_ENDPOINTS];
            let ep_slice: &[u8] = if self.local_endpoints.is_empty() {
                &[1]
            } else {
                let count = self.local_endpoints.len().min(MAX_LOCAL_ENDPOINTS);
                for (dst, ep) in ep_buf[..count]
                    .iter_mut()
                    .zip(self.local_endpoints[..count].iter())
                {
                    *dst = ep.endpoint;
                }
                &ep_buf[..count]
            };
            let replied = self.build_zdo_reply_spinel(
                rx_ctx,
                src_addr,
                ZDO_ACTIVE_EP_RSP,
                now_us,
                |_, buf| {
                    ActiveEpRsp::encode_slice_into(
                        tsn,
                        ZDO_STATUS_SUCCESS,
                        COORDINATOR_SHORT_ADDR,
                        ep_slice,
                        buf,
                    )
                },
            );
            return Ok(Some((
                if replied {
                    HostEvent::ZdoRequestReplied {
                        src_addr,
                        cluster_id: ZDO_ACTIVE_EP_REQ,
                        tsn,
                    }
                } else {
                    HostEvent::IgnoredMacFrame(FrameType::Data)
                },
                None,
            )));
        } else if !is_broadcast {
            let status = self.zdo_non_coord_desc_status(nwk_addr);
            let replied = self.build_zdo_reply_spinel(
                rx_ctx,
                src_addr,
                ZDO_ACTIVE_EP_RSP,
                now_us,
                |_, buf| ActiveEpRsp::encode_slice_into(tsn, status, nwk_addr, &[], buf),
            );
            return Ok(Some((
                if replied {
                    HostEvent::ZdoRequestReplied {
                        src_addr,
                        cluster_id: ZDO_ACTIVE_EP_REQ,
                        tsn,
                    }
                } else {
                    HostEvent::IgnoredMacFrame(FrameType::Data)
                },
                None,
            )));
        }
        Ok(None)
    }

    pub(super) fn handle_zdo_match_desc_req(
        &mut self,
        aps_payload: &[u8],
        rx_ctx: RxContext,
        now_us: u64,
        src_addr: u16,
        is_broadcast: bool,
    ) -> Result<Option<(HostEvent, Option<RxApsMeta>)>, HostError> {
        let (tsn, nwk_addr_of_interest, profile_id, in_cluster_bytes, out_cluster_bytes) =
            parse_match_desc_req_header(aps_payload)?;
        if nwk_addr_of_interest == COORDINATOR_SHORT_ADDR
            || nwk_addr_of_interest == NWK_BROADCAST_RX_ON_IDLE
            || nwk_addr_of_interest == NWK_BROADCAST_ROUTERS
            || nwk_addr_of_interest == NWK_BROADCAST_ALL
        {
            #[inline]
            fn cluster_list_intersects(req_bytes: &[u8], ep_clusters: &[u16]) -> bool {
                req_bytes.as_chunks::<2>().0.iter().any(|&c| {
                    let cid = u16::from_le_bytes(c);
                    ep_clusters.contains(&cid)
                })
            }
            const DEFAULT_EP1_IN: [u16; 4] = [0x0000, 0x0003, 0x000A, 0x0019];
            const DEFAULT_EP1_OUT: [u16; 3] = [0x0004, 0x0006, 0x0008];

            let mut match_buf = [0u8; MAX_LOCAL_ENDPOINTS];
            let mut match_len = 0usize;
            if self.local_endpoints.is_empty() {
                if (profile_id == PROFILE_HA || profile_id == 0xFFFF)
                    && (cluster_list_intersects(in_cluster_bytes, &DEFAULT_EP1_IN)
                        || cluster_list_intersects(out_cluster_bytes, &DEFAULT_EP1_OUT))
                {
                    match_buf[0] = 1;
                    match_len = 1;
                }
            } else {
                for ep in &self.local_endpoints {
                    if (ep.profile_id == profile_id || profile_id == 0xFFFF)
                        && (cluster_list_intersects(in_cluster_bytes, &ep.in_clusters)
                            || cluster_list_intersects(out_cluster_bytes, &ep.out_clusters))
                        && match_len < match_buf.len()
                    {
                        match_buf[match_len] = ep.endpoint;
                        match_len += 1;
                    }
                }
            }
            // Per Zigbee PRO §2.4.3.1.7, suppress Match_Desc_rsp on broadcast when
            // no local endpoints match.
            if match_len == 0 && is_broadcast {
                return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
            }
            let replied = self.build_zdo_reply_spinel(
                rx_ctx,
                src_addr,
                ZDO_MATCH_DESC_RSP,
                now_us,
                |_, buf| {
                    ActiveEpRsp::encode_slice_into(
                        tsn,
                        ZDO_STATUS_SUCCESS,
                        COORDINATOR_SHORT_ADDR,
                        &match_buf[..match_len],
                        buf,
                    )
                },
            );
            return Ok(Some((
                if replied {
                    HostEvent::ZdoRequestReplied {
                        src_addr,
                        cluster_id: ZDO_MATCH_DESC_REQ,
                        tsn,
                    }
                } else {
                    HostEvent::IgnoredMacFrame(FrameType::Data)
                },
                None,
            )));
        } else if !is_broadcast && nwk_addr_of_interest < 0xFFF8 {
            let status = self.zdo_non_coord_desc_status(nwk_addr_of_interest);
            let replied = self.build_zdo_reply_spinel(
                rx_ctx,
                src_addr,
                ZDO_MATCH_DESC_RSP,
                now_us,
                |_, buf| {
                    ActiveEpRsp::encode_slice_into(tsn, status, nwk_addr_of_interest, &[], buf)
                },
            );
            return Ok(Some((
                if replied {
                    HostEvent::ZdoRequestReplied {
                        src_addr,
                        cluster_id: ZDO_MATCH_DESC_REQ,
                        tsn,
                    }
                } else {
                    HostEvent::IgnoredMacFrame(FrameType::Data)
                },
                None,
            )));
        }
        Ok(None)
    }

    pub(super) fn handle_zdo_power_desc_req(
        &mut self,
        aps_payload: &[u8],
        rx_ctx: RxContext,
        now_us: u64,
        src_addr: u16,
        is_broadcast: bool,
    ) -> Result<Option<(HostEvent, Option<RxApsMeta>)>, HostError> {
        let (tsn, nwk_addr) = parse_power_desc_req(aps_payload)?;
        if nwk_addr == COORDINATOR_SHORT_ADDR {
            let rsp_bytes = PowerDescRsp::coordinator(tsn).encode();
            let replied = self.build_zdo_reply_spinel(
                rx_ctx,
                src_addr,
                ZDO_POWER_DESC_RSP,
                now_us,
                |_, buf| {
                    if buf.len() < rsp_bytes.len() {
                        return Err(ApsZclError::BufferTooSmall);
                    }
                    buf[..rsp_bytes.len()].copy_from_slice(&rsp_bytes);
                    Ok(rsp_bytes.len())
                },
            );
            return Ok(Some((
                if replied {
                    HostEvent::ZdoRequestReplied {
                        src_addr,
                        cluster_id: ZDO_POWER_DESC_REQ,
                        tsn,
                    }
                } else {
                    HostEvent::IgnoredMacFrame(FrameType::Data)
                },
                None,
            )));
        } else if !is_broadcast {
            let status = self.zdo_non_coord_desc_status(nwk_addr);
            let replied = self.build_zdo_reply_spinel(
                rx_ctx,
                src_addr,
                ZDO_POWER_DESC_RSP,
                now_us,
                |_, buf| {
                    if buf.len() < 4 {
                        return Err(ApsZclError::BufferTooSmall);
                    }
                    buf[0] = tsn;
                    buf[1] = status;
                    buf[2..4].copy_from_slice(&nwk_addr.to_le_bytes());
                    Ok(4)
                },
            );
            return Ok(Some((
                if replied {
                    HostEvent::ZdoRequestReplied {
                        src_addr,
                        cluster_id: ZDO_POWER_DESC_REQ,
                        tsn,
                    }
                } else {
                    HostEvent::IgnoredMacFrame(FrameType::Data)
                },
                None,
            )));
        }
        Ok(None)
    }

    pub(super) fn handle_zdo_simple_desc_req(
        &mut self,
        aps_payload: &[u8],
        rx_ctx: RxContext,
        now_us: u64,
        src_addr: u16,
        is_broadcast: bool,
    ) -> Result<Option<(HostEvent, Option<RxApsMeta>)>, HostError> {
        let (tsn, nwk_addr, endpoint) = parse_simple_desc_req(aps_payload)?;
        if nwk_addr == COORDINATOR_SHORT_ADDR {
            let inactive_status = if matches!(endpoint, 1..=240 | 242) {
                ZDO_STATUS_NOT_ACTIVE
            } else {
                ZDO_STATUS_INVALID_EP
            };
            let replied = self.build_zdo_reply_spinel(
                rx_ctx,
                src_addr,
                ZDO_SIMPLE_DESC_RSP,
                now_us,
                |host, buf| {
                    if host.local_endpoints.is_empty() {
                        let (status, desc_bytes): (u8, &[u8]) = if endpoint == 1 {
                            (ZDO_STATUS_SUCCESS, &SimpleDescriptor::COORDINATOR_EP1_BYTES)
                        } else {
                            (inactive_status, &[])
                        };
                        SimpleDescRsp::encode_into(
                            tsn,
                            status,
                            COORDINATOR_SHORT_ADDR,
                            desc_bytes,
                            buf,
                        )
                    } else if let Some(ep) = host
                        .local_endpoints
                        .iter()
                        .find(|ep| ep.endpoint == endpoint)
                    {
                        SimpleDescRsp::encode_descriptor_into(
                            tsn,
                            ZDO_STATUS_SUCCESS,
                            COORDINATOR_SHORT_ADDR,
                            ep.endpoint,
                            ep.profile_id,
                            ep.device_id,
                            ep.device_version,
                            &ep.in_clusters,
                            &ep.out_clusters,
                            buf,
                        )
                    } else {
                        SimpleDescRsp::encode_into(
                            tsn,
                            inactive_status,
                            COORDINATOR_SHORT_ADDR,
                            &[],
                            buf,
                        )
                    }
                },
            );
            return Ok(Some((
                if replied {
                    HostEvent::ZdoRequestReplied {
                        src_addr,
                        cluster_id: ZDO_SIMPLE_DESC_REQ,
                        tsn,
                    }
                } else {
                    HostEvent::IgnoredMacFrame(FrameType::Data)
                },
                None,
            )));
        } else if !is_broadcast {
            let status = if !matches!(endpoint, 1..=240 | 242) {
                ZDO_STATUS_INVALID_EP
            } else {
                self.zdo_non_coord_desc_status(nwk_addr)
            };
            let replied = self.build_zdo_reply_spinel(
                rx_ctx,
                src_addr,
                ZDO_SIMPLE_DESC_RSP,
                now_us,
                |_, buf| SimpleDescRsp::encode_into(tsn, status, nwk_addr, &[], buf),
            );
            return Ok(Some((
                if replied {
                    HostEvent::ZdoRequestReplied {
                        src_addr,
                        cluster_id: ZDO_SIMPLE_DESC_REQ,
                        tsn,
                    }
                } else {
                    HostEvent::IgnoredMacFrame(FrameType::Data)
                },
                None,
            )));
        }
        Ok(None)
    }

    #[inline]
    fn zdo_non_coord_desc_status(&self, nwk_addr: u16) -> u8 {
        if self
            .short_to_ieee
            .get(&nwk_addr)
            .is_some_and(|ieee| self.end_device_children.contains(ieee))
        {
            ZDO_STATUS_NO_DESCRIPTOR
        } else {
            ZDO_STATUS_DEVICE_NOT_FOUND
        }
    }
}
