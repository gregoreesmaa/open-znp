//! ZDO Network Management (`05-3474-23` §2.4.3.3):
//! `Mgmt_Lqi` and `Mgmt_Rtg` (with `Mgmt_Leave` / `Mgmt_Permit_Joining` / `Mgmt_NWK_Update`
//! handled via the coordinator ZDO/host APIs).

use ieee802154_core::frame::FrameType;

use crate::aps_zcl::{
    parse_mgmt_lqi_req, parse_mgmt_rtg_req, MgmtLqiNeighborEntry, MgmtLqiRsp, MgmtRtgEntry,
    MgmtRtgRsp, MGMT_LQI_MAX_ENTRIES_PER_RSP, MGMT_RTG_MAX_ENTRIES_PER_RSP, ZDO_MGMT_LQI_REQ,
    ZDO_MGMT_LQI_RSP, ZDO_MGMT_RTG_REQ, ZDO_MGMT_RTG_RSP, ZDO_STATUS_SUCCESS,
};
use crate::host::{HostError, HostEvent, RxApsMeta, RxContext, ZigbeeHost};
use crate::nwk::DeviceType;

impl ZigbeeHost {
    pub(super) fn handle_zdo_mgmt_lqi_req(
        &mut self,
        aps_payload: &[u8],
        rx_ctx: RxContext,
        now_us: u64,
        _lqi: u8,
        src_addr: u16,
    ) -> Result<Option<(HostEvent, Option<RxApsMeta>)>, HostError> {
        let (tsn, start_index) = parse_mgmt_lqi_req(aps_payload)?;
        let total_clamped = self.neighbors.len().min(u8::MAX as usize) as u8;
        let start = start_index as usize;
        let mut entries = [MgmtLqiNeighborEntry {
            extended_pan_id: 0,
            extended_addr: 0,
            network_addr: 0,
            flags1: 0,
            flags2: 0,
            depth: 0,
            lqi: 0,
        }; MGMT_LQI_MAX_ENTRIES_PER_RSP];
        // Sort neighbor short addresses ascending on the stack for deterministic pagination
        // (`NeighborTable` is `FxHashMap`-backed, so iteration order is unsorted).
        let mut sorted = [0u16; crate::nwk::MAX_NEIGHBORS];
        let mut total = 0usize;
        for n in self.neighbors.iter() {
            if total < sorted.len() {
                sorted[total] = n.short_addr;
                total += 1;
            }
        }
        sorted[..total].sort_unstable();
        let mut entry_count = 0usize;
        for &short_addr in sorted[..total]
            .iter()
            .skip(start)
            .take(MGMT_LQI_MAX_ENTRIES_PER_RSP)
        {
            let Some(n) = self.neighbors.get(short_addr) else {
                continue;
            };
            let dev_type: u8 = match n.device_type {
                DeviceType::Coordinator => 0x00,
                DeviceType::Router => 0x01,
                DeviceType::EndDevice => 0x02,
            };
            let rx_on: u8 = if self.sleepy_neighbors.contains(&n.short_addr) {
                0x00
            } else {
                0x01
            };
            let rel: u8 = if n.device_type == DeviceType::EndDevice {
                0x01 // Child
            } else {
                0x02 // Sibling
            };
            let permit_joining: u8 = match n.device_type {
                DeviceType::EndDevice => 0x00,
                DeviceType::Router | DeviceType::Coordinator => 0x02,
            };
            entries[entry_count] = MgmtLqiNeighborEntry {
                extended_pan_id: self.config.extended_pan_id,
                extended_addr: n
                    .ext_addr
                    .or_else(|| self.short_to_ieee.get(&n.short_addr).copied())
                    .unwrap_or(u64::MAX),
                network_addr: n.short_addr,
                flags1: (dev_type & 0x03) | ((rx_on & 0x03) << 2) | ((rel & 0x07) << 4),
                flags2: permit_joining,
                depth: 1,
                lqi: n.lqi,
            };
            entry_count += 1;
        }
        let replied =
            self.build_zdo_reply_spinel(rx_ctx, src_addr, ZDO_MGMT_LQI_RSP, now_us, |_, buf| {
                MgmtLqiRsp::encode_entries_into(
                    tsn,
                    ZDO_STATUS_SUCCESS,
                    total_clamped,
                    start_index,
                    &entries[..entry_count],
                    buf,
                )
            });
        return Ok(Some((
            if replied {
                HostEvent::ZdoRequestReplied {
                    src_addr,
                    cluster_id: ZDO_MGMT_LQI_REQ,
                    tsn,
                }
            } else {
                HostEvent::IgnoredMacFrame(FrameType::Data)
            },
            None,
        )));
    }

    pub(super) fn handle_zdo_mgmt_rtg_req(
        &mut self,
        aps_payload: &[u8],
        rx_ctx: RxContext,
        now_us: u64,
        src_addr: u16,
    ) -> Result<Option<(HostEvent, Option<RxApsMeta>)>, HostError> {
        let (tsn, start_index) = parse_mgmt_rtg_req(aps_payload)?;
        let start = usize::from(start_index);
        let mut entries = [MgmtRtgEntry {
            destination_addr: 0,
            status_and_flags: 0,
            next_hop_addr: 0,
        }; MGMT_RTG_MAX_ENTRIES_PER_RSP];
        let mut entry_count = 0usize;
        let mut total_count = 0usize;
        for sr in self.source_routes.iter_primary() {
            if total_count >= start && entry_count < MGMT_RTG_MAX_ENTRIES_PER_RSP {
                entries[entry_count] = MgmtRtgEntry {
                    destination_addr: sr.dst_addr,
                    status_and_flags: 0x00, // ACTIVE
                    next_hop_addr: *sr.relays.last().unwrap_or(&sr.dst_addr),
                };
                entry_count += 1;
            }
            total_count += 1;
        }
        let total_entries = total_count.min(u8::MAX as usize) as u8;
        let replied =
            self.build_zdo_reply_spinel(rx_ctx, src_addr, ZDO_MGMT_RTG_RSP, now_us, |_, buf| {
                MgmtRtgRsp::encode_entries_into(
                    tsn,
                    ZDO_STATUS_SUCCESS,
                    total_entries,
                    start_index,
                    &entries[..entry_count],
                    buf,
                )
            });
        return Ok(Some((
            if replied {
                HostEvent::ZdoRequestReplied {
                    src_addr,
                    cluster_id: ZDO_MGMT_RTG_REQ,
                    tsn,
                }
            } else {
                HostEvent::IgnoredMacFrame(FrameType::Data)
            },
            None,
        )));
    }
}
