// SPDX-License-Identifier: MIT OR Apache-2.0

//! Stateful Z-Stack 3.x.0 ZNP server handling MT requests locally against
//! [NvStore] and emitting high-level [ZnpAction] events for the Zigbee host.

mod mt_af_gp;
mod mt_sys;
mod mt_util_appcnf_sapi;
mod mt_zdo;
mod nv_engine;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::commands::*;
#[cfg(not(all(feature = "nv-compact", not(feature = "nv-full"))))]
use crate::frame::MAX_PAYLOAD_LEN;
use crate::frame::{MtCmdType, MtFrame, MtFrameRef, MtSubsys};
use crate::nv::*;

/// Default IEEE 802.15.4 channel (channel 15 = `1 << 15`).
pub const DEFAULT_CHANNEL: u8 = 15;
/// Default channel mask (channel 15).
pub const DEFAULT_CHANNEL_MASK: u32 = 1u32 << DEFAULT_CHANNEL;
/// Default PAN ID (`0x1A62`, matching standard Zigbee coordinator defaults).
pub const DEFAULT_PAN_ID: u16 = 0x1A62;
/// Default TX power in dBm.
pub const DEFAULT_TX_POWER_DBM: i8 = 5;
/// Default security level (5 = ENC-MIC-32).
pub const DEFAULT_SECURITY_LEVEL: u8 = 0x05;
/// Maximum permitted NV item length in bytes (prevents OOM from malformed host requests).
const MAX_NV_ITEM_LEN: usize = 4096;
/// Maximum number of ZDO group entries stored in RAM.
#[cfg(not(all(feature = "nv-compact", not(feature = "nv-full"))))]
pub const MAX_GROUPS: usize = 64;
/// Maximum number of ZDO group entries stored in RAM (`nv-compact` profile).
#[cfg(all(feature = "nv-compact", not(feature = "nv-full")))]
pub const MAX_GROUPS: usize = 16;
/// Maximum number of ZDO callback cluster registrations stored in RAM.
#[cfg(not(all(feature = "nv-compact", not(feature = "nv-full"))))]
pub const MAX_ZDO_CALLBACKS: usize = 64;
/// Maximum number of ZDO callback cluster registrations stored in RAM (`nv-compact` profile).
#[cfg(all(feature = "nv-compact", not(feature = "nv-full")))]
pub const MAX_ZDO_CALLBACKS: usize = 32;
/// Maximum number of locally registered AF endpoints (matches `ZigbeeHost::MAX_LOCAL_ENDPOINTS`).
#[cfg(not(all(feature = "nv-compact", not(feature = "nv-full"))))]
pub const MAX_AF_ENDPOINTS: usize = 32;
/// Maximum number of locally registered AF endpoints (`nv-compact` profile).
#[cfg(all(feature = "nv-compact", not(feature = "nv-full")))]
pub const MAX_AF_ENDPOINTS: usize = 16;
/// Maximum number of associated short addresses tracked in RAM (matches the
/// maximum capacity of `UTIL_GET_DEVICE_INFO` payload: `(250 - 14) / 2 = 118`).
#[cfg(not(all(feature = "nv-compact", not(feature = "nv-full"))))]
pub const MAX_ASSOC_DEVICES: usize = (MAX_PAYLOAD_LEN - 14) / 2;
/// Maximum number of associated short addresses tracked in RAM (`nv-compact` profile).
#[cfg(all(feature = "nv-compact", not(feature = "nv-full")))]
pub const MAX_ASSOC_DEVICES: usize = 64;

/// Registered Application Framework (AF) endpoint descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfEndpoint {
    pub endpoint: u8,
    pub app_prof_id: u16,
    pub app_device_id: u16,
    pub app_dev_ver: u8,
    pub latency_req: u8,
    pub in_clusters: Vec<u16>,
    pub out_clusters: Vec<u16>,
}

/// Unified outgoing AF data request emitted to the host stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfSendRequest {
    /// Destination address mode (`0x01` group, `0x02` short, `0x03` IEEE, `0x0F` broadcast).
    pub dst_addr_mode: u8,
    /// Destination address (for short/group modes, lower 2 bytes are LE `u16`).
    pub dst_addr: [u8; 8],
    pub dst_endpoint: u8,
    pub dst_pan_id: u16,
    pub src_endpoint: u8,
    pub cluster_id: u16,
    pub trans_id: u8,
    pub options: u8,
    pub radius: u8,
    /// Optional source-routing relay list (populated by `AF_DATA_REQUEST_SRC_RTG`).
    pub relay_list: Vec<u16>,
    pub data: Vec<u8>,
}

impl AfSendRequest {
    /// Convenience accessor for the 16-bit short/group destination address.
    #[inline]
    pub const fn dst_short_addr(&self) -> u16 {
        u16::from_le_bytes([self.dst_addr[0], self.dst_addr[1]])
    }
}

/// Borrowed outgoing AF data request emitted to the host stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AfSendRequestRef<'a> {
    /// Destination address mode (`0x01` group, `0x02` short, `0x03` IEEE, `0x0F` broadcast).
    pub dst_addr_mode: u8,
    /// Destination address (for short/group modes, lower 2 bytes are LE `u16`).
    pub dst_addr: [u8; 8],
    pub dst_endpoint: u8,
    pub dst_pan_id: u16,
    pub src_endpoint: u8,
    pub cluster_id: u16,
    pub trans_id: u8,
    pub options: u8,
    pub radius: u8,
    /// Optional source-routing relay list (populated by `AF_DATA_REQUEST_SRC_RTG`).
    /// `None` for `AF_DATA_REQUEST` / `AF_DATA_REQUEST_EXT`; `Some(relays)` for `AF_DATA_REQUEST_SRC_RTG`.
    pub relay_list: Option<&'a [u16]>,
    pub data: &'a [u8],
}

impl<'a> AfSendRequestRef<'a> {
    /// Convenience accessor for the 16-bit short/group destination address.
    #[inline]
    pub const fn dst_short_addr(&self) -> u16 {
        u16::from_le_bytes([self.dst_addr[0], self.dst_addr[1]])
    }

    /// Allocate an owned [`AfSendRequest`] copy of this request.
    pub fn to_owned(&self) -> AfSendRequest {
        AfSendRequest {
            dst_addr_mode: self.dst_addr_mode,
            dst_addr: self.dst_addr,
            dst_endpoint: self.dst_endpoint,
            dst_pan_id: self.dst_pan_id,
            src_endpoint: self.src_endpoint,
            cluster_id: self.cluster_id,
            trans_id: self.trans_id,
            options: self.options,
            radius: self.radius,
            relay_list: self.relay_list.map(|r| r.to_vec()).unwrap_or_default(),
            data: self.data.to_vec(),
        }
    }
}

/// Validated `AF_INTER_PAN_CTL` action (`SWRA198` §3.2.1.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterPanCtlAction {
    /// Restore home channel (`InterPanClr`).
    Clr,
    /// Temporarily switch to an Inter-PAN channel (`11..=26`, `InterPanSet`).
    Set { channel: u8 },
    /// Register an AF endpoint for Inter-PAN frames (`InterPanReg`).
    Reg { endpoint: u8 },
    /// Check Inter-PAN status (`InterPanChk`).
    Chk,
}

/// Borrowed high-level action emitted by [`ZnpServer`] for the Zigbee host runtime to execute.
#[derive(Clone, PartialEq, Eq)]
pub enum ZnpActionRef<'a> {
    /// Host requested a soft or hard coordinator reset.
    SoftReset {
        reset_type: u8,
        clear_config: bool,
        clear_state: bool,
    },
    /// Form or restore the Zigbee coordinator network.
    FormNetwork {
        channel_mask: u32,
        pan_id: u16,
        extended_pan_id: [u8; 8],
        network_key: Option<Zeroizing<[u8; 16]>>,
    },
    /// Open/start BDB network steering.
    StartNetworkSteering,
    /// Permit or close joining on coordinator or remote router.
    PermitJoin {
        addr_mode: u8,
        dst_addr: u16,
        duration: u8,
        tc_significance: u8,
    },
    /// Transmit an APS/AF data frame.
    SendAfData(AfSendRequestRef<'a>),
    /// Transmit a ZDO request payload (if bridged directly).
    SendZdo { cluster_id: u16, payload: &'a [u8] },
    /// Install a device-specific Trust Center link key / install code.
    AddInstallCode {
        format: u8,
        ieee_addr: [u8; 8],
        code: &'a [u8],
    },
    /// Update radio transmit power in dBm.
    SetTxPower { dbm: i8 },
    /// Inter-PAN control (`AF_INTER_PAN_CTL`: Clr/Set/Reg).
    InterPanCtl(InterPanCtlAction),
    /// Enable or disable BDB `bdbJoinUsesInstallCodeKey` enforcement.
    SetJoinUsesInstallCodeKey(bool),
    /// Enable or disable BDB `bdbTrustCenterRequireKeyExchange` (`APP_CNF_BDB_SET_TC_REQUIRE_KEY_EXCHANGE`).
    SetTcRequireKeyExchange(bool),
    /// Enable or disable well-known-key rejoins (`APP_CNF_SET_ALLOWREJOIN_TC_POLICY`).
    SetAllowRejoinTcPolicy(bool),
    /// Initiate route discovery (`ZDO_EXT_ROUTE_DISC`, `0x2545`).
    ExtRouteDisc {
        dst_addr: u16,
        options: u8,
        radius: u8,
    },
    /// Check route status (`ZDO_EXT_ROUTE_CHECK`, `0x2546`).
    ExtRouteCheck {
        dst_addr: u16,
        rt_status: u8,
        options: u8,
    },
    /// Remove a device from the coordinator association/child table (`UTIL_ASSOC_REMOVE`).
    AssocRemove { ext_addr: [u8; 8] },
    /// Add/update a device in the coordinator association/child table (`UTIL_ASSOC_ADD`).
    AssocAdd {
        short_addr: u16,
        ext_addr: [u8; 8],
        node_relation: u8,
    },
}

impl<'a> ZnpActionRef<'a> {
    /// Allocate an owned [`ZnpAction`] copy of this action.
    pub fn to_owned(&self) -> ZnpAction {
        match self {
            Self::SoftReset {
                reset_type,
                clear_config,
                clear_state,
            } => ZnpAction::SoftReset {
                reset_type: *reset_type,
                clear_config: *clear_config,
                clear_state: *clear_state,
            },
            Self::FormNetwork {
                channel_mask,
                pan_id,
                extended_pan_id,
                network_key,
            } => ZnpAction::FormNetwork {
                channel_mask: *channel_mask,
                pan_id: *pan_id,
                extended_pan_id: *extended_pan_id,
                network_key: network_key.clone(),
            },
            Self::StartNetworkSteering => ZnpAction::StartNetworkSteering,
            Self::PermitJoin {
                addr_mode,
                dst_addr,
                duration,
                tc_significance,
            } => ZnpAction::PermitJoin {
                addr_mode: *addr_mode,
                dst_addr: *dst_addr,
                duration: *duration,
                tc_significance: *tc_significance,
            },
            Self::SendAfData(req) => ZnpAction::SendAfData(req.to_owned()),
            Self::SendZdo {
                cluster_id,
                payload,
            } => ZnpAction::SendZdo {
                cluster_id: *cluster_id,
                payload: payload.to_vec(),
            },
            Self::AddInstallCode {
                format,
                ieee_addr,
                code,
            } => ZnpAction::AddInstallCode {
                format: *format,
                ieee_addr: *ieee_addr,
                code: code.to_vec(),
            },
            Self::SetTxPower { dbm } => ZnpAction::SetTxPower { dbm: *dbm },
            Self::InterPanCtl(action) => ZnpAction::InterPanCtl(*action),
            Self::SetJoinUsesInstallCodeKey(enabled) => {
                ZnpAction::SetJoinUsesInstallCodeKey(*enabled)
            }
            Self::SetTcRequireKeyExchange(require) => ZnpAction::SetTcRequireKeyExchange(*require),
            Self::SetAllowRejoinTcPolicy(allow) => ZnpAction::SetAllowRejoinTcPolicy(*allow),
            Self::ExtRouteDisc {
                dst_addr,
                options,
                radius,
            } => ZnpAction::ExtRouteDisc {
                dst_addr: *dst_addr,
                options: *options,
                radius: *radius,
            },
            Self::ExtRouteCheck {
                dst_addr,
                rt_status,
                options,
            } => ZnpAction::ExtRouteCheck {
                dst_addr: *dst_addr,
                rt_status: *rt_status,
                options: *options,
            },
            Self::AssocRemove { ext_addr } => ZnpAction::AssocRemove {
                ext_addr: *ext_addr,
            },
            Self::AssocAdd {
                short_addr,
                ext_addr,
                node_relation,
            } => ZnpAction::AssocAdd {
                short_addr: *short_addr,
                ext_addr: *ext_addr,
                node_relation: *node_relation,
            },
        }
    }
}

impl core::fmt::Debug for ZnpActionRef<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SoftReset {
                reset_type,
                clear_config,
                clear_state,
            } => f
                .debug_struct("SoftReset")
                .field("reset_type", reset_type)
                .field("clear_config", clear_config)
                .field("clear_state", clear_state)
                .finish(),
            Self::FormNetwork {
                channel_mask,
                pan_id,
                extended_pan_id,
                network_key,
            } => f
                .debug_struct("FormNetwork")
                .field("channel_mask", channel_mask)
                .field("pan_id", pan_id)
                .field("extended_pan_id", extended_pan_id)
                .field("network_key", &network_key.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::StartNetworkSteering => f.write_str("StartNetworkSteering"),
            Self::PermitJoin {
                addr_mode,
                dst_addr,
                duration,
                tc_significance,
            } => f
                .debug_struct("PermitJoin")
                .field("addr_mode", addr_mode)
                .field("dst_addr", dst_addr)
                .field("duration", duration)
                .field("tc_significance", tc_significance)
                .finish(),
            Self::SendAfData(req) => f.debug_tuple("SendAfData").field(req).finish(),
            Self::SendZdo {
                cluster_id,
                payload,
            } => f
                .debug_struct("SendZdo")
                .field("cluster_id", cluster_id)
                .field("payload", payload)
                .finish(),
            Self::AddInstallCode {
                format,
                ieee_addr,
                code: _,
            } => f
                .debug_struct("AddInstallCode")
                .field("format", format)
                .field("ieee_addr", ieee_addr)
                .field("code", &"[REDACTED]")
                .finish(),
            Self::SetTxPower { dbm } => f.debug_struct("SetTxPower").field("dbm", dbm).finish(),
            Self::InterPanCtl(action) => f.debug_tuple("InterPanCtl").field(action).finish(),
            Self::SetJoinUsesInstallCodeKey(enabled) => f
                .debug_tuple("SetJoinUsesInstallCodeKey")
                .field(enabled)
                .finish(),
            Self::SetTcRequireKeyExchange(require) => f
                .debug_tuple("SetTcRequireKeyExchange")
                .field(require)
                .finish(),
            Self::SetAllowRejoinTcPolicy(allow) => f
                .debug_tuple("SetAllowRejoinTcPolicy")
                .field(allow)
                .finish(),
            Self::ExtRouteDisc {
                dst_addr,
                options,
                radius,
            } => f
                .debug_struct("ExtRouteDisc")
                .field("dst_addr", dst_addr)
                .field("options", options)
                .field("radius", radius)
                .finish(),
            Self::ExtRouteCheck {
                dst_addr,
                rt_status,
                options,
            } => f
                .debug_struct("ExtRouteCheck")
                .field("dst_addr", dst_addr)
                .field("rt_status", rt_status)
                .field("options", options)
                .finish(),
            Self::AssocRemove { ext_addr } => f
                .debug_struct("AssocRemove")
                .field("ext_addr", ext_addr)
                .finish(),
            Self::AssocAdd {
                short_addr,
                ext_addr,
                node_relation,
            } => f
                .debug_struct("AssocAdd")
                .field("short_addr", short_addr)
                .field("ext_addr", ext_addr)
                .field("node_relation", node_relation)
                .finish(),
        }
    }
}

/// High-level action emitted by [`ZnpServer`] for the Zigbee host runtime to execute.
#[derive(Clone, PartialEq, Eq)]
pub enum ZnpAction {
    /// Host requested a soft or hard coordinator reset.
    SoftReset {
        reset_type: u8,
        clear_config: bool,
        clear_state: bool,
    },
    /// Form or restore the Zigbee coordinator network.
    FormNetwork {
        channel_mask: u32,
        pan_id: u16,
        extended_pan_id: [u8; 8],
        network_key: Option<Zeroizing<[u8; 16]>>,
    },
    /// Open/start BDB network steering.
    StartNetworkSteering,
    /// Permit or close joining on coordinator or remote router.
    PermitJoin {
        addr_mode: u8,
        dst_addr: u16,
        duration: u8,
        tc_significance: u8,
    },
    /// Transmit an APS/AF data frame.
    SendAfData(AfSendRequest),
    /// Transmit a ZDO request payload (if bridged directly).
    SendZdo { cluster_id: u16, payload: Vec<u8> },
    /// Install a device-specific Trust Center link key / install code.
    AddInstallCode {
        format: u8,
        ieee_addr: [u8; 8],
        code: Vec<u8>,
    },
    /// Update radio transmit power in dBm.
    SetTxPower { dbm: i8 },
    /// Inter-PAN control (`AF_INTER_PAN_CTL`: Clr/Set/Reg).
    InterPanCtl(InterPanCtlAction),
    /// Enable or disable BDB `bdbJoinUsesInstallCodeKey` enforcement.
    SetJoinUsesInstallCodeKey(bool),
    /// Enable or disable BDB `bdbTrustCenterRequireKeyExchange` (`APP_CNF_BDB_SET_TC_REQUIRE_KEY_EXCHANGE`).
    SetTcRequireKeyExchange(bool),
    /// Enable or disable well-known-key rejoins (`APP_CNF_SET_ALLOWREJOIN_TC_POLICY`).
    SetAllowRejoinTcPolicy(bool),
    /// Initiate route discovery (`ZDO_EXT_ROUTE_DISC`, `0x2545`).
    ExtRouteDisc {
        dst_addr: u16,
        options: u8,
        radius: u8,
    },
    /// Check route status (`ZDO_EXT_ROUTE_CHECK`, `0x2546`).
    ExtRouteCheck {
        dst_addr: u16,
        rt_status: u8,
        options: u8,
    },
    /// Remove a device from the coordinator association/child table (`UTIL_ASSOC_REMOVE`).
    AssocRemove { ext_addr: [u8; 8] },
    /// Add/update a device in the coordinator association/child table (`UTIL_ASSOC_ADD`).
    AssocAdd {
        short_addr: u16,
        ext_addr: [u8; 8],
        node_relation: u8,
    },
}

impl core::fmt::Debug for ZnpAction {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SoftReset {
                reset_type,
                clear_config,
                clear_state,
            } => f
                .debug_struct("SoftReset")
                .field("reset_type", reset_type)
                .field("clear_config", clear_config)
                .field("clear_state", clear_state)
                .finish(),
            Self::FormNetwork {
                channel_mask,
                pan_id,
                extended_pan_id,
                network_key,
            } => f
                .debug_struct("FormNetwork")
                .field("channel_mask", channel_mask)
                .field("pan_id", pan_id)
                .field("extended_pan_id", extended_pan_id)
                .field("network_key", &network_key.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::StartNetworkSteering => f.write_str("StartNetworkSteering"),
            Self::PermitJoin {
                addr_mode,
                dst_addr,
                duration,
                tc_significance,
            } => f
                .debug_struct("PermitJoin")
                .field("addr_mode", addr_mode)
                .field("dst_addr", dst_addr)
                .field("duration", duration)
                .field("tc_significance", tc_significance)
                .finish(),
            Self::SendAfData(req) => f.debug_tuple("SendAfData").field(req).finish(),
            Self::SendZdo {
                cluster_id,
                payload,
            } => f
                .debug_struct("SendZdo")
                .field("cluster_id", cluster_id)
                .field("payload", payload)
                .finish(),
            Self::AddInstallCode {
                format,
                ieee_addr,
                code: _,
            } => f
                .debug_struct("AddInstallCode")
                .field("format", format)
                .field("ieee_addr", ieee_addr)
                .field("code", &"[REDACTED]")
                .finish(),
            Self::SetTxPower { dbm } => f.debug_struct("SetTxPower").field("dbm", dbm).finish(),
            Self::InterPanCtl(action) => f.debug_tuple("InterPanCtl").field(action).finish(),
            Self::SetJoinUsesInstallCodeKey(enabled) => f
                .debug_tuple("SetJoinUsesInstallCodeKey")
                .field(enabled)
                .finish(),
            Self::SetTcRequireKeyExchange(require) => f
                .debug_tuple("SetTcRequireKeyExchange")
                .field(require)
                .finish(),
            Self::SetAllowRejoinTcPolicy(allow) => f
                .debug_tuple("SetAllowRejoinTcPolicy")
                .field(allow)
                .finish(),
            Self::ExtRouteDisc {
                dst_addr,
                options,
                radius,
            } => f
                .debug_struct("ExtRouteDisc")
                .field("dst_addr", dst_addr)
                .field("options", options)
                .field("radius", radius)
                .finish(),
            Self::ExtRouteCheck {
                dst_addr,
                rt_status,
                options,
            } => f
                .debug_struct("ExtRouteCheck")
                .field("dst_addr", dst_addr)
                .field("rt_status", rt_status)
                .field("options", options)
                .finish(),
            Self::AssocRemove { ext_addr } => f
                .debug_struct("AssocRemove")
                .field("ext_addr", ext_addr)
                .finish(),
            Self::AssocAdd {
                short_addr,
                ext_addr,
                node_relation,
            } => f
                .debug_struct("AssocAdd")
                .field("short_addr", short_addr)
                .field("ext_addr", ext_addr)
                .field("node_relation", node_relation)
                .finish(),
        }
    }
}

impl Drop for ZnpAction {
    fn drop(&mut self) {
        if let Self::AddInstallCode { code, .. } = self {
            zeroize::Zeroize::zeroize(code.as_mut_slice());
        }
    }
}

/// Result of handling one incoming [`MtFrame`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZnpOutput {
    /// Outgoing MT `SRSP` and/or `AREQ` frames to send back over serial.
    pub responses: Vec<MtFrame>,
    /// High-level actions for the host Zigbee stack to execute.
    pub actions: Vec<ZnpAction>,
}

/// Live per-device telemetry populated by `ZigbeeHost` for `UTIL_ASSOC_FIND_DEVICE` /
/// `UTIL_ASSOC_GET_WITH_ADDRESS`.
#[derive(Clone, Copy, Debug, Default)]
pub struct AssocDeviceTelemetry {
    pub rx_lqi: u8,
    pub tx_cost: u8,
    pub age: u8,
    pub in_key_seq_num: u8,
    pub in_frm_cntr: u32,
    pub device_timeout: u32,
    pub timeout_counter: u32,
    pub keepalive_rcv: u8,
}

/// Stateful Z-Stack 3.x.0 ZNP protocol server.
#[derive(Debug, Clone)]
pub struct ZnpServer<N: NvStore> {
    nv: N,
    hw_ieee_addr: [u8; 8],
    ieee_addr: [u8; 8],
    short_addr: u16,
    pan_id: u16,
    extended_pan_id: [u8; 8],
    channel: u8,
    primary_channel_mask: u32,
    secondary_channel_mask: u32,
    device_state: ZdoDeviceState,
    tx_power: i8,
    tc_require_key_exchange: bool,
    allow_rejoin_tc_policy: Option<bool>,
    join_uses_install_code_key: bool,
    version: SysVersionRsp,
    capabilities: u16,
    endpoints: BTreeMap<u8, AfEndpoint>,
    zdo_callbacks: BTreeSet<u16>,
    zdo_wildcard_cb: bool,
    /// Sorted `(ieee_u64, short_addr)` pairs (binary-searched; avoids a separate
    /// `BTreeMap<u64, u16>` monomorphization and B-tree node heap overhead).
    addr_mgr: Vec<(u64, u16)>,
    use_external_addr_mgr: bool,
    assoc_devices: Vec<u16>,
    /// Sorted `(short_addr, node_relation)` pairs (binary-searched; avoids a separate
    /// `BTreeMap<u16, u8>` monomorphization and B-tree node heap overhead).
    assoc_relations: Vec<(u16, u8)>,
    groups: Vec<(u8, u16, Vec<u8>)>,
    deleted_virtual_nv: Vec<u64>,
    interpan_channel: Option<u8>,
    interpan_endpoint: Option<u8>,
    extaddr_needs_reconcile: bool,
    nwk_cfg_needs_reconcile: bool,
}

impl<N: NvStore> ZnpServer<N> {
    /// Construct a new `ZnpServer` with the given NV backend and coordinator IEEE address.
    pub fn new(nv: N, ieee_addr: [u8; 8]) -> Self {
        let mut server = Self {
            nv,
            hw_ieee_addr: ieee_addr,
            ieee_addr,
            short_addr: 0x0000,
            pan_id: DEFAULT_PAN_ID,
            extended_pan_id: ieee_addr,
            channel: DEFAULT_CHANNEL,
            primary_channel_mask: DEFAULT_CHANNEL_MASK,
            secondary_channel_mask: 0,
            device_state: ZdoDeviceState::Hold,
            tx_power: DEFAULT_TX_POWER_DBM,
            tc_require_key_exchange: true,
            allow_rejoin_tc_policy: None,
            join_uses_install_code_key: false,
            version: SysVersionRsp::zstack_3x0_default(),
            capabilities: mt_cap::DEFAULT,
            endpoints: BTreeMap::new(),
            zdo_callbacks: BTreeSet::new(),
            zdo_wildcard_cb: false,
            addr_mgr: Vec::new(),
            use_external_addr_mgr: false,
            assoc_devices: Vec::new(),
            assoc_relations: Vec::new(),
            groups: Vec::new(),
            deleted_virtual_nv: Vec::new(),
            interpan_channel: None,
            interpan_endpoint: None,
            extaddr_needs_reconcile: true,
            nwk_cfg_needs_reconcile: true,
        };
        // Seed NV_EXTADDR if not already persisted (single lookup, zero-copy).
        let _ = server.reconcile_extaddr();
        server.extended_pan_id = server.ieee_addr;
        // Pre-seed NV_NWKKEY (0x0082, 21 zero bytes) so Z2M AdapterNvMemory.init()
        // detects unaligned Z-Stack 3.x NV struct layout.
        if matches!(
            server.nv.try_len(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID),
            Ok(None)
        ) {
            server.nv.set_osal(NV_NWKKEY, &[0u8; 21]);
        }
        let _ = server.reconcile_nwk_cfg();
        server
    }

    /// Borrow the underlying NV store.
    pub fn nv(&self) -> &N {
        &self.nv
    }

    /// Mutably borrow the underlying NV store.
    pub fn nv_mut(&mut self) -> &mut N {
        &mut self.nv
    }

    /// Current coordinator 64-bit IEEE address.
    #[inline]
    pub const fn ieee_addr(&self) -> [u8; 8] {
        self.ieee_addr
    }

    /// Read an NV item into `out` in a single lookup on the common present path,
    /// falling back to `try_len` only when `get_into` returns `None` so absent
    /// items (`Ok(None)`) are distinguished from transient NV I/O errors (`Err(())`).
    #[inline(never)]
    fn try_get_nv_into(
        &self,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        out: &mut [u8],
    ) -> Result<Option<usize>, ()> {
        match self.nv.get_into(sys_id, item_id, sub_id, out) {
            Some(n) => Ok(Some(n)),
            None => match self.nv.try_len(sys_id, item_id, sub_id) {
                Ok(None) => Ok(None),
                Ok(Some(_)) | Err(()) => Err(()),
            },
        }
    }

    /// Re-attempt reading `NV_EXTADDR` when boot-time seeding failed closed on a transient NV I/O
    /// error. Returns `true` when `self.ieee_addr` is reconciled with NV (or no reconcile was
    /// needed), and `false` if NV is still returning an I/O error.
    #[must_use]
    pub fn reconcile_extaddr(&mut self) -> bool {
        if !self.extaddr_needs_reconcile {
            return true;
        }
        let mut ext_buf = [0u8; 9];
        match self.try_get_nv_into(NV_SYS_ID_OSAL, NV_EXTADDR, NV_OSAL_SUB_ID, &mut ext_buf) {
            Ok(Some(8)) => {
                self.ieee_addr.copy_from_slice(&ext_buf[..8]);
                self.extaddr_needs_reconcile = false;
                true
            }
            Ok(Some(_)) => {
                self.extaddr_needs_reconcile = false;
                true
            }
            Ok(None) => {
                let ieee_addr = self.hw_ieee_addr;
                self.ieee_addr = ieee_addr;
                self.nv.set_osal(NV_EXTADDR, &ieee_addr);
                self.clear_virtual_nv_tombstone(NV_SYS_ID_OSAL, NV_EXTADDR, NV_OSAL_SUB_ID);
                self.extaddr_needs_reconcile = false;
                true
            }
            Err(()) => false,
        }
    }

    /// Re-attempt reading `NV_PANID`, `NV_EXTENDED_PAN_ID`, `NV_CHANLIST`, and `NV_NIB` when
    /// boot-time initialization failed closed on a transient NV I/O error.
    /// Returns `true` when all four items are reconciled with NV (or no reconcile was needed),
    /// and `false` if any item is still returning an I/O error.
    #[must_use]
    pub fn reconcile_nwk_cfg(&mut self) -> bool {
        if !self.nwk_cfg_needs_reconcile {
            return true;
        }
        let mut any_err = false;
        let mut buf = [0u8; 111];
        match self.try_get_nv_into(NV_SYS_ID_OSAL, NV_PANID, NV_OSAL_SUB_ID, &mut buf[..3]) {
            Ok(Some(n)) if n >= 2 => self.pan_id = u16::from_le_bytes([buf[0], buf[1]]),
            Ok(_) => {}
            Err(()) => any_err = true,
        }
        match self.try_get_nv_into(
            NV_SYS_ID_OSAL,
            NV_EXTENDED_PAN_ID,
            NV_OSAL_SUB_ID,
            &mut buf[..9],
        ) {
            Ok(Some(8)) => self.extended_pan_id.copy_from_slice(&buf[..8]),
            Ok(_) => {}
            Err(()) => any_err = true,
        }
        match self.try_get_nv_into(NV_SYS_ID_OSAL, NV_CHANLIST, NV_OSAL_SUB_ID, &mut buf[..5]) {
            Ok(Some(n)) if n >= 4 => {
                let mask = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                self.primary_channel_mask = mask;
                if let Some(ch) = first_channel_from_mask(mask) {
                    self.channel = ch;
                }
            }
            Ok(_) => {}
            Err(()) => any_err = true,
        }
        match self.try_get_nv_into(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID, &mut buf) {
            Ok(Some(n)) if n >= 61 => self.sync_from_osal_nv(NV_NIB, &buf[..61]),
            Ok(_) => {}
            Err(()) => any_err = true,
        }
        if !any_err {
            self.nwk_cfg_needs_reconcile = false;
            true
        } else {
            false
        }
    }

    /// Current coordinator 16-bit short address.
    #[inline]
    pub const fn short_addr(&self) -> u16 {
        self.short_addr
    }

    /// Current PAN ID.
    #[inline]
    pub const fn pan_id(&self) -> u16 {
        self.pan_id
    }

    /// Current 64-bit Extended PAN ID.
    #[inline]
    pub const fn extended_pan_id(&self) -> [u8; 8] {
        self.extended_pan_id
    }

    /// Active IEEE 802.15.4 channel (11..=26).
    #[inline]
    pub const fn channel(&self) -> u8 {
        self.channel
    }

    /// Update the active IEEE 802.15.4 channel (11..=26) and synchronize `NV_CHANLIST` and `NV_NIB[22]`.
    pub fn set_channel(&mut self, channel: u8) {
        if !(11..=26).contains(&channel) {
            return;
        }
        let mask = 1u32 << channel;
        self.channel = channel;
        self.primary_channel_mask = mask;
        self.set_osal_if_changed(NV_CHANLIST, &mask.to_le_bytes());
        let mut nib = [0u8; 111];
        let mask_bytes = mask.to_le_bytes();
        if self
            .nv
            .get_into(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID, &mut nib)
            == Some(110)
            && (nib[22] != channel || nib[36..40] != mask_bytes)
        {
            nib[22] = channel;
            nib[36..40].copy_from_slice(&mask_bytes);
            let _ = self
                .nv
                .try_set(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID, &nib[..110]);
        }
    }

    /// Update the active IEEE 802.15.4 16-bit PAN ID (`0x0001..=0xFFFE`) and synchronize
    /// `NV_PANID` and `NV_NIB[33..35]`.
    pub fn set_pan_id(&mut self, pan_id: u16) {
        if pan_id == 0x0000 || pan_id == 0xFFFF {
            return;
        }
        let pan_bytes = pan_id.to_le_bytes();
        self.pan_id = pan_id;
        self.set_osal_if_changed(NV_PANID, &pan_bytes);
        let mut nib = [0u8; 111];
        if self
            .nv
            .get_into(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID, &mut nib)
            == Some(110)
            && nib[33..35] != pan_bytes
        {
            nib[33..35].copy_from_slice(&pan_bytes);
            let _ = self
                .nv
                .try_set(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID, &nib[..110]);
        }
    }

    /// Active primary channel mask (`NV_CHANLIST`).
    #[inline]
    pub const fn primary_channel_mask(&self) -> u32 {
        self.primary_channel_mask
    }

    /// Update the active primary channel mask (valid 2.4 GHz channels `11..=26`) and
    /// persist `NV_CHANLIST`.
    pub fn set_primary_channel_mask(&mut self, mask: u32) {
        const VALID_24GHZ_MASK: u32 = 0x07FF_F800;
        if (mask & VALID_24GHZ_MASK) == 0 || (mask & !VALID_24GHZ_MASK) != 0 {
            return;
        }
        self.primary_channel_mask = mask;
        self.set_osal_if_changed(NV_CHANLIST, &mask.to_le_bytes());
    }

    /// Active Inter-PAN channel if configured via `AF_INTER_PAN_CTL(Set)`.
    #[inline]
    pub const fn interpan_channel(&self) -> Option<u8> {
        self.interpan_channel
    }

    /// Clear any active Inter-PAN channel override (e.g. after restoring the home channel).
    #[inline]
    pub fn clear_interpan_channel(&mut self) {
        self.interpan_channel = None;
    }

    /// Registered Inter-PAN endpoint if configured via `AF_INTER_PAN_CTL(Reg)`.
    #[inline]
    pub const fn interpan_endpoint(&self) -> Option<u8> {
        self.interpan_endpoint
    }

    /// Current ZDO device state.
    #[inline]
    pub const fn device_state(&self) -> ZdoDeviceState {
        self.device_state
    }

    /// Current TX power in dBm.
    #[inline]
    pub const fn tx_power(&self) -> i8 {
        self.tx_power
    }

    /// Explicit `APP_CNF_SET_ALLOWREJOIN_TC_POLICY` override if set since last reset.
    #[inline]
    pub const fn allow_rejoin_tc_policy(&self) -> Option<bool> {
        self.allow_rejoin_tc_policy
    }

    /// Update the explicit `APP_CNF_SET_ALLOWREJOIN_TC_POLICY` override.
    #[inline]
    pub fn set_allow_rejoin_tc_policy(&mut self, allow: Option<bool>) {
        self.allow_rejoin_tc_policy = allow;
    }

    /// Whether Trust Center link key exchange is required.
    #[inline]
    pub const fn tc_require_key_exchange(&self) -> bool {
        self.tc_require_key_exchange
    }

    /// Whether Zigbee 3.0 BDB `bdbJoinUsesInstallCodeKey` enforcement is active.
    #[inline]
    pub const fn join_uses_install_code_key(&self) -> bool {
        self.join_uses_install_code_key
    }

    /// Map of currently registered AF endpoints.
    pub fn endpoints(&self) -> &BTreeMap<u8, AfEndpoint> {
        &self.endpoints
    }

    /// Local endpoint group memberships `(endpoint, group_id, name)`.
    pub fn groups(&self) -> &[(u8, u16, Vec<u8>)] {
        &self.groups
    }

    /// Set of ZDO cluster IDs registered via `ZDO_MSG_CB_REGISTER`.
    pub fn zdo_callbacks(&self) -> &BTreeSet<u16> {
        &self.zdo_callbacks
    }

    /// Return `true` if the host registered a ZDO callback for `cluster_id`
    /// (or wildcard `0xFFFF`).
    #[inline]
    pub fn has_zdo_callback(&self, cluster_id: u16) -> bool {
        self.zdo_wildcard_cb || self.zdo_callbacks.contains(&cluster_id)
    }

    /// Override the reported `SYS_VERSION` response.
    pub fn set_version(&mut self, version: SysVersionRsp) {
        self.version = version;
    }

    /// Configure whether IEEE <-> short address mappings are maintained externally.
    ///
    /// When `enabled` is `true`, [`Self::register_device_addr`] updates `assoc_devices`
    /// without populating the internal `addr_mgr` map, avoiding a duplicate `BTreeMap`
    /// when the host resolves lookups via [`Self::handle_frame_ref_with_addr_lookup`].
    #[inline]
    pub fn set_use_external_addr_mgr(&mut self, enabled: bool) {
        self.use_external_addr_mgr = enabled;
    }

    #[inline]
    pub(super) fn assoc_relation_get(&self, short_addr: u16) -> Option<u8> {
        self.assoc_relations
            .binary_search_by_key(&short_addr, |&(s, _)| s)
            .ok()
            .map(|i| self.assoc_relations[i].1)
    }

    #[inline]
    fn assoc_relation_set(&mut self, short_addr: u16, node_relation: u8) {
        match self
            .assoc_relations
            .binary_search_by_key(&short_addr, |&(s, _)| s)
        {
            Ok(i) => self.assoc_relations[i].1 = node_relation,
            Err(i) => self.assoc_relations.insert(i, (short_addr, node_relation)),
        }
    }

    #[inline]
    fn assoc_relation_remove(&mut self, short_addr: u16) {
        if let Ok(i) = self
            .assoc_relations
            .binary_search_by_key(&short_addr, |&(s, _)| s)
        {
            self.assoc_relations.remove(i);
        }
    }

    #[inline]
    pub(super) fn addr_mgr_get(&self, ieee_u64: u64) -> Option<u16> {
        self.addr_mgr
            .binary_search_by_key(&ieee_u64, |&(k, _)| k)
            .ok()
            .map(|i| self.addr_mgr[i].1)
    }

    #[inline]
    fn addr_mgr_insert(&mut self, ieee_u64: u64, short_addr: u16) -> Option<u16> {
        match self.addr_mgr.binary_search_by_key(&ieee_u64, |&(k, _)| k) {
            Ok(i) => Some(core::mem::replace(&mut self.addr_mgr[i].1, short_addr)),
            Err(i) => {
                self.addr_mgr.insert(i, (ieee_u64, short_addr));
                None
            }
        }
    }

    #[inline]
    fn addr_mgr_remove(&mut self, ieee_u64: u64) -> Option<u16> {
        self.addr_mgr
            .binary_search_by_key(&ieee_u64, |&(k, _)| k)
            .ok()
            .map(|i| self.addr_mgr.remove(i).1)
    }

    /// Record or update an IEEE <-> short address mapping for `UTIL_ADDRMGR_EXT_ADDR_LOOKUP`.
    pub fn register_device_addr(&mut self, ieee_addr: [u8; 8], short_addr: u16) {
        let _ = self.register_device_addr_evicted(ieee_addr, short_addr);
    }

    /// Record or update an IEEE <-> short address mapping for `UTIL_ADDRMGR_EXT_ADDR_LOOKUP`,
    /// returning the short address evicted from `assoc_devices` if capacity was exceeded.
    pub fn register_device_addr_evicted(
        &mut self,
        ieee_addr: [u8; 8],
        short_addr: u16,
    ) -> Option<u16> {
        if short_addr == 0x0000 || short_addr >= 0xFFF8 {
            return None;
        }
        if !self.use_external_addr_mgr {
            let ieee_u64 = u64::from_le_bytes(ieee_addr);
            let mut displaced_other = false;
            self.addr_mgr.retain(|&(k, v)| {
                if k != ieee_u64 && v == short_addr {
                    displaced_other = true;
                    false
                } else {
                    true
                }
            });
            if displaced_other {
                self.assoc_relation_remove(short_addr);
            }
            if let Some(old_short) = self.addr_mgr_insert(ieee_u64, short_addr) {
                if old_short != short_addr && !self.addr_mgr.iter().any(|&(_, v)| v == old_short) {
                    self.assoc_devices.retain(|&a| a != old_short);
                    self.assoc_relation_remove(old_short);
                }
            }
        }
        let mut evicted_short = None;
        if !self.assoc_devices.contains(&short_addr) {
            if self.assoc_devices.len() >= MAX_ASSOC_DEVICES {
                let evict_idx = self
                    .assoc_devices
                    .iter()
                    .position(|&s| matches!(self.assoc_relation_get(s), None | Some(0x06)))
                    .unwrap_or(0);
                let evicted = self.assoc_devices.remove(evict_idx);
                self.assoc_relation_remove(evicted);
                if !self.use_external_addr_mgr {
                    self.addr_mgr.retain(|&(_, s)| s != evicted);
                }
                evicted_short = Some(evicted);
            }
            self.assoc_devices.push(short_addr);
        }
        evicted_short
    }

    /// Record the Z-Stack `nodeRelation` (`0x00`=parent, `0x01`=child_rfd, `0x02`=child_rfd_rx_idle,
    /// `0x03`=child_ffd, `0x04`=child_ffd_rx_idle, `0x05`=neighbor) for an associated device.
    pub fn set_assoc_node_relation(&mut self, short_addr: u16, node_relation: u8) {
        if short_addr != 0x0000 && self.assoc_devices.contains(&short_addr) {
            self.assoc_relation_set(short_addr, node_relation);
        }
    }

    /// Associated device short addresses currently tracked by the ZNP server.
    #[inline]
    pub fn assoc_devices(&self) -> &[u16] {
        &self.assoc_devices
    }

    /// Remove a short address from the associated device list.
    ///
    /// Used when [`Self::set_use_external_addr_mgr`] is enabled and an external
    /// address manager replaces or evicts an existing device's short address.
    pub fn remove_assoc_short_addr(&mut self, short_addr: u16) {
        self.assoc_devices.retain(|&a| a != short_addr);
        self.assoc_relation_remove(short_addr);
    }

    /// Clear all tracked associated device entries and their node relations.
    pub fn clear_assoc_devices(&mut self) {
        self.assoc_devices.clear();
        self.assoc_relations.clear();
    }

    /// Notify the ZNP server that the host stack has formed/restored the network.
    ///
    /// Transitions device state to [`ZdoDeviceState::ZbCoord`] and returns the
    /// `ZDO_STATE_CHANGE_IND(0x09)` and `APP_CNF_BDB_COMMISSIONING_NOTIFICATION`
    /// indication frames to send to the host.
    pub fn set_network_formed(
        &mut self,
        pan_id: u16,
        extended_pan_id: [u8; 8],
        channel: u8,
    ) -> Vec<MtFrame> {
        let had_unreconciled_extaddr = self.extaddr_needs_reconcile;
        let had_unreconciled_nwk_cfg = self.nwk_cfg_needs_reconcile;
        let _ = self.reconcile_extaddr();
        let allow_extaddr_write = !had_unreconciled_extaddr && !self.extaddr_needs_reconcile;
        let allow_nwk_cfg_write = !had_unreconciled_nwk_cfg;
        let pan_id = if pan_id == 0x0000 || pan_id == 0xFFFF {
            let mixed = u16::from_le_bytes([
                self.ieee_addr[0] ^ extended_pan_id[0],
                self.ieee_addr[1] ^ extended_pan_id[1],
            ]) ^ u16::from_le_bytes([
                self.ieee_addr[6] ^ extended_pan_id[6],
                self.ieee_addr[7] ^ extended_pan_id[7],
            ]);
            1 + (mixed % 0xFFF7)
        } else {
            pan_id
        };
        self.pan_id = pan_id;
        self.extended_pan_id = extended_pan_id;
        self.channel = channel;
        if (11..=26).contains(&channel) {
            let active_bit = 1u32 << channel;
            let mask = if (self.primary_channel_mask & active_bit) != 0 {
                self.primary_channel_mask
            } else {
                active_bit
            };
            self.primary_channel_mask = mask;
            if allow_nwk_cfg_write {
                self.set_osal_if_changed(NV_CHANLIST, &mask.to_le_bytes());
            }
        }
        self.interpan_channel = None;
        self.device_state = ZdoDeviceState::ZbCoord;

        if allow_extaddr_write {
            let ieee_addr = self.ieee_addr;
            self.set_osal_if_changed(NV_EXTADDR, &ieee_addr);
        }
        if allow_nwk_cfg_write {
            self.set_osal_if_changed(NV_PANID, &pan_id.to_le_bytes());
            self.set_osal_if_changed(NV_EXTENDED_PAN_ID, &extended_pan_id);
        }
        self.set_osal_if_changed(NV_LOGICAL_TYPE, &[0x00]);
        self.set_osal_if_changed(NV_BDBNODEISONANETWORK, &[0x01]);
        if allow_extaddr_write
            && allow_nwk_cfg_write
            && matches!(
                self.nv
                    .try_len(NV_SYS_ID_OSAL, NV_TCLK_SEED, NV_OSAL_SUB_ID),
                Ok(None)
            )
        {
            let mut seed = [0u8; 16];
            seed[0..8].copy_from_slice(&self.ieee_addr);
            seed[8..16].copy_from_slice(&extended_pan_id);
            if seed == [0u8; 16] {
                seed[0] = 0x5A;
            }
            let _ = self
                .nv
                .try_set(NV_SYS_ID_OSAL, NV_TCLK_SEED, NV_OSAL_SUB_ID, &seed);
        }

        let mut sec_buf = [0u8; 2];
        let security_level = match self.nv.get_into(
            NV_SYS_ID_OSAL,
            NV_SECURITY_LEVEL,
            NV_OSAL_SUB_ID,
            &mut sec_buf,
        ) {
            Some(n) if n >= 1 => sec_buf[0],
            _ => DEFAULT_SECURITY_LEVEL,
        };

        // Populate NV_NIB (0x0021) - 110-byte unaligned Z-Stack 3.x NIB.
        // Preserve restored fields (e.g., nwkUpdateId, nwkManagerAddr) when a full
        // 110-byte NIB is already present in NV; fail closed on transient NV read errors.
        let mut nib = NIB_TEMPLATE;
        let mut scratch = [0u8; 111];
        let (nib_present_110, nib_io_err) =
            match self.try_get_nv_into(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID, &mut scratch) {
                Err(()) => (false, true),
                Ok(Some(len)) if len == nib.len() => {
                    nib.copy_from_slice(&scratch[..110]);
                    (true, false)
                }
                Ok(_) => (false, false),
            };
        if !nib_io_err && allow_extaddr_write && allow_nwk_cfg_write {
            update_unaligned_nib(
                &mut nib,
                self.short_addr,
                self.ieee_addr,
                pan_id,
                extended_pan_id,
                channel,
                self.primary_channel_mask,
                security_level,
            );
            if (nib_present_110 && nib == scratch[..110])
                || self
                    .nv
                    .try_set(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID, &nib)
            {
                self.clear_virtual_nv_tombstone(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID);
            }
        }

        // Populate NV_NWK_ACTIVE_KEY_INFO (0x003A, 17 B) and NV_NWKKEY (0x0082, 21 B),
        // preserving any existing keySeqNum from NV_NWK_ACTIVE_KEY_INFO[0] or NV_NWKKEY[0],
        // and failing closed on any transient NV read error.
        let mut key_scratch = Zeroizing::new([0u8; 22]);
        let (precfg_key, precfg_io_err) = match self.try_get_nv_into(
            NV_SYS_ID_OSAL,
            NV_PRECFGKEY,
            NV_OSAL_SUB_ID,
            &mut key_scratch[..17],
        ) {
            Err(()) => (None, true),
            Ok(Some(16)) if key_scratch[..16] != [0u8; 16] => {
                let mut k = Zeroizing::new([0u8; 16]);
                k.copy_from_slice(&key_scratch[..16]);
                (Some(k), false)
            }
            Ok(_) => (None, false),
        };
        let (active_info_seq, active_info_key, active_info_present_17, active_info_io_err) =
            match self.try_get_nv_into(
                NV_SYS_ID_OSAL,
                NV_NWK_ACTIVE_KEY_INFO,
                NV_OSAL_SUB_ID,
                &mut key_scratch[..18],
            ) {
                Err(()) => (None, None, false, true),
                Ok(Some(n)) if n >= 1 => {
                    let seq = Some(key_scratch[0]);
                    let key = if n >= 17 && key_scratch[1..17] != [0u8; 16] {
                        let mut k = Zeroizing::new([0u8; 16]);
                        k.copy_from_slice(&key_scratch[1..17]);
                        Some(k)
                    } else {
                        None
                    };
                    (seq, key, n == 17, false)
                }
                Ok(_) => (None, None, false, false),
            };
        let (nwk_key_seq, nwk_key_fc, nwk_key_present_21, nwk_key_io_err) = match self
            .try_get_nv_into(
                NV_SYS_ID_OSAL,
                NV_NWKKEY,
                NV_OSAL_SUB_ID,
                &mut key_scratch[..22],
            ) {
            Err(()) => (None, 0u32, false, true),
            Ok(Some(n)) if n >= 1 => {
                let seq = Some(key_scratch[0]);
                let fc = if n >= 21 {
                    u32::from_le_bytes([
                        key_scratch[17],
                        key_scratch[18],
                        key_scratch[19],
                        key_scratch[20],
                    ])
                } else {
                    0
                };
                (seq, fc, n == 21, false)
            }
            Ok(_) => (None, 0u32, false, false),
        };
        let (sec_mat_fc, sec_mat_present_12, sec_mat_io_err) = match self.try_get_nv_into(
            NV_SYS_ID_ZSTACK,
            EX_NWK_SEC_MATERIAL_TABLE,
            0,
            &mut scratch[..13],
        ) {
            Err(()) => (0u32, false, true),
            Ok(Some(n)) if n >= 4 => (
                u32::from_le_bytes([scratch[0], scratch[1], scratch[2], scratch[3]]),
                n == 12,
                false,
            ),
            Ok(_) => (0u32, false, false),
        };

        let key_seq_num = active_info_seq.or(nwk_key_seq).unwrap_or(0x00);
        let key_material_io_err = precfg_io_err || active_info_io_err;
        let existing_fc = sec_mat_fc.max(nwk_key_fc);
        if let Some(active_key) = active_info_key.as_deref().or(precfg_key.as_deref()) {
            let active_info_write_ok =
                !key_material_io_err && (active_info_seq.is_some() || !nwk_key_io_err);
            let mut active_key_info = Zeroizing::new([0u8; 17]);
            active_key_info[0] = key_seq_num;
            active_key_info[1..17].copy_from_slice(&active_key[..]);
            if active_info_write_ok {
                let active_info_unchanged = active_info_present_17
                    && active_info_seq == Some(key_seq_num)
                    && active_info_key.as_deref() == Some(active_key);
                if active_info_unchanged
                    || self.nv.try_set(
                        NV_SYS_ID_OSAL,
                        NV_NWK_ACTIVE_KEY_INFO,
                        NV_OSAL_SUB_ID,
                        &active_key_info[..],
                    )
                {
                    self.clear_virtual_nv_tombstone(
                        NV_SYS_ID_OSAL,
                        NV_NWK_ACTIVE_KEY_INFO,
                        NV_OSAL_SUB_ID,
                    );
                }
                if matches!(
                    self.nv
                        .try_len(NV_SYS_ID_OSAL, NV_NWK_ALTERN_KEY_INFO, NV_OSAL_SUB_ID),
                    Ok(None)
                ) && self.nv.try_set(
                    NV_SYS_ID_OSAL,
                    NV_NWK_ALTERN_KEY_INFO,
                    NV_OSAL_SUB_ID,
                    &active_key_info[..],
                ) {
                    self.clear_virtual_nv_tombstone(
                        NV_SYS_ID_OSAL,
                        NV_NWK_ALTERN_KEY_INFO,
                        NV_OSAL_SUB_ID,
                    );
                }
            }

            if !key_material_io_err && !nwk_key_io_err && !sec_mat_io_err {
                let mut nwk_key = Zeroizing::new([0u8; 21]);
                nwk_key[0] = key_seq_num;
                nwk_key[1..17].copy_from_slice(&active_key[..]);
                nwk_key[17..21].copy_from_slice(&existing_fc.to_le_bytes());
                if (nwk_key_present_21 && key_scratch[..21] == nwk_key[..])
                    || self
                        .nv
                        .try_set(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID, &nwk_key[..])
                {
                    self.clear_virtual_nv_tombstone(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID);
                }
            }
        }

        // Populate EX_NWK_SEC_MATERIAL_TABLE (sys_id=1, item_id=7, sub_id=0, 12 B):
        // FrameCounter (u32 LE) + extendedPanID (8 B).
        if !sec_mat_io_err && !nwk_key_io_err && allow_nwk_cfg_write && allow_extaddr_write {
            let mut sec_mat = [0u8; 12];
            sec_mat[0..4].copy_from_slice(&existing_fc.to_le_bytes());
            sec_mat[4..12].copy_from_slice(&extended_pan_id);
            if (sec_mat_present_12 && scratch[..12] == sec_mat)
                || self
                    .nv
                    .try_set(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &sec_mat)
            {
                self.clear_virtual_nv_tombstone(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0);
            }
        }

        vec![
            ZdoStateChangeInd {
                state: ZdoDeviceState::ZbCoord.as_u8(),
            }
            .to_frame(),
            AppCnfBdbCommissioningNotification {
                status: ZnpStatus::Success.as_u8(),
                commissioning_mode: bdb_notif_mode::FORMATION,
                remaining_commissioning_modes: 0,
            }
            .to_frame(),
        ]
    }

    /// Build `AF_DATA_CONFIRM` indication frame.
    pub fn build_af_data_confirm(&self, status: u8, endpoint: u8, trans_id: u8) -> MtFrame {
        AfDataConfirm {
            status,
            endpoint,
            trans_id,
        }
        .to_frame()
    }

    /// Build `AF_INCOMING_MSG` indication frame.
    pub fn build_af_incoming_msg(&self, msg: &AfIncomingMsg) -> MtFrame {
        msg.to_frame()
    }

    /// Build `AF_INCOMING_MSG_EXT` indication frame.
    pub fn build_af_incoming_msg_ext(&self, msg: &AfIncomingMsgExt) -> MtFrame {
        msg.to_frame()
    }

    /// Update state and build `ZDO_STATE_CHANGE_IND` indication frame.
    pub fn build_zdo_state_change_ind(&mut self, state: ZdoDeviceState) -> MtFrame {
        self.device_state = state;
        ZdoStateChangeInd {
            state: state.as_u8(),
        }
        .to_frame()
    }

    /// Record device address and build `ZDO_END_DEVICE_ANNCE_IND` frame.
    pub fn build_zdo_end_device_annce_ind(&mut self, ind: &ZdoEndDeviceAnnceInd) -> MtFrame {
        self.register_device_addr(ind.ieee_addr, ind.nwk_addr);
        ind.to_frame()
    }

    /// Record device address and build `ZDO_TC_DEV_IND` frame.
    pub fn build_zdo_tc_dev_ind(&mut self, ind: &ZdoTcDevInd) -> MtFrame {
        self.register_device_addr(ind.ext_addr, ind.src_nwk_addr);
        ind.to_frame()
    }

    /// Build `ZDO_LEAVE_IND` frame.
    pub fn build_zdo_leave_ind(&mut self, ind: &ZdoLeaveInd) -> MtFrame {
        if ind.rejoin == 0 && !self.use_external_addr_mgr {
            let ieee = u64::from_le_bytes(ind.ext_addr);
            let old_short = self.addr_mgr_remove(ieee);
            if let Some(s) = old_short {
                if !self.addr_mgr.iter().any(|&(_, v)| v == s) {
                    self.assoc_devices.retain(|&a| a != s);
                    self.assoc_relation_remove(s);
                }
            }
            if !self.addr_mgr.iter().any(|&(_, v)| v == ind.src_addr) {
                self.assoc_devices.retain(|&a| a != ind.src_addr);
                self.assoc_relation_remove(ind.src_addr);
            }
        }
        ind.to_frame()
    }

    /// Build `ZDO_PERMIT_JOIN_IND` frame.
    pub fn build_zdo_permit_join_ind(&self, duration: u8) -> MtFrame {
        ZdoPermitJoinInd { duration }.to_frame()
    }

    /// Build `ZDO_MGMT_PERMIT_JOIN_RSP` frame.
    pub fn build_zdo_mgmt_permit_join_rsp(&self, src_addr: u16, status: u8) -> MtFrame {
        ZdoMgmtPermitJoinRsp { src_addr, status }.to_frame()
    }

    /// Build `ZDO_SRC_RTG_IND` frame.
    pub fn build_zdo_src_rtg_ind(&self, ind: &ZdoSrcRtgInd) -> MtFrame {
        ind.to_frame()
    }

    /// Build `ZDO_MSG_CB_INCOMING` frame if the host registered for `msg.cluster_id`
    /// (or wildcard `0xFFFF`).
    pub fn build_zdo_msg_cb_incoming(&self, msg: &ZdoMsgCbIncoming) -> Option<MtFrame> {
        if self.has_zdo_callback(msg.cluster_id) {
            Some(msg.to_frame())
        } else {
            None
        }
    }

    /// Dispatch an incoming [`MtFrame`] and produce outgoing frames and host actions.
    pub fn handle_frame(&mut self, frame: &MtFrame) -> ZnpOutput {
        let mut out = ZnpOutput::default();
        self.handle_frame_ref_with(
            frame.as_ref(),
            |rsp| out.responses.push(rsp.to_owned()),
            |act| out.actions.push(act.to_owned()),
        );
        out
    }

    /// Dispatch an incoming [`MtFrameRef`], emitting borrowed responses and actions
    /// directly to caller-supplied callbacks without intermediate heap allocations.
    pub fn handle_frame_ref_with<FR, FA>(
        &mut self,
        frame: MtFrameRef<'_>,
        mut on_response: FR,
        mut on_action: FA,
    ) where
        FR: FnMut(MtFrameRef<'_>),
        FA: FnMut(ZnpActionRef<'_>),
    {
        self.handle_frame_ref_dyn(frame, &mut on_response, &mut on_action, &|_| None, &|_| {
            None
        });
    }

    /// Update the cached radio TX power in dBm (e.g., from MG24 `SpinelProp::PhyTxPower`
    /// `PropValueIs` after hardware clamping).
    pub fn set_tx_power(&mut self, dbm: i8) {
        self.tx_power = dbm;
    }

    /// Dispatch an incoming [`MtFrameRef`] with an external IEEE-to-short address
    /// lookup fallback for `UTIL_ADDRMGR_EXT_ADDR_LOOKUP` and `UTIL_ASSOC_GET_WITH_ADDRESS`.
    pub fn handle_frame_ref_with_addr_lookup<FR, FA, FL>(
        &mut self,
        frame: MtFrameRef<'_>,
        mut on_response: FR,
        mut on_action: FA,
        lookup_short: FL,
    ) where
        FR: FnMut(MtFrameRef<'_>),
        FA: FnMut(ZnpActionRef<'_>),
        FL: Fn(u64) -> Option<u16>,
    {
        self.handle_frame_ref_dyn(
            frame,
            &mut on_response,
            &mut on_action,
            &lookup_short,
            &|_| None,
        );
    }

    /// Dispatch an incoming [`MtFrameRef`] with both IEEE-to-short address lookup and live
    /// per-device telemetry lookup for `UTIL_ASSOC_FIND_DEVICE` / `UTIL_ASSOC_GET_WITH_ADDRESS`.
    pub fn handle_frame_ref_with_lookups<FR, FA, FL, FT>(
        &mut self,
        frame: MtFrameRef<'_>,
        mut on_response: FR,
        mut on_action: FA,
        lookup_short: FL,
        lookup_assoc: FT,
    ) where
        FR: FnMut(MtFrameRef<'_>),
        FA: FnMut(ZnpActionRef<'_>),
        FL: Fn(u64) -> Option<u16>,
        FT: Fn(u16) -> Option<AssocDeviceTelemetry>,
    {
        self.handle_frame_ref_dyn(
            frame,
            &mut on_response,
            &mut on_action,
            &lookup_short,
            &lookup_assoc,
        );
    }

    #[inline(never)]
    fn handle_frame_ref_dyn(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
        on_action: &mut dyn FnMut(ZnpActionRef<'_>),
        lookup_short: &dyn Fn(u64) -> Option<u16>,
        lookup_assoc: &dyn Fn(u16) -> Option<AssocDeviceTelemetry>,
    ) {
        match frame.subsys {
            MtSubsys::Sys => self.handle_sys_ref(frame, on_response, on_action),
            MtSubsys::Af => self.handle_af_ref(frame, on_response, on_action),
            MtSubsys::Zdo => self.handle_zdo_ref(frame, on_response, on_action),
            MtSubsys::Util => {
                self.handle_util_ref(frame, on_response, on_action, lookup_short, lookup_assoc)
            }
            MtSubsys::AppCnf => self.handle_app_cnf_ref(frame, on_response, on_action),
            MtSubsys::Sapi => self.handle_sapi_ref(frame, on_response),
            MtSubsys::Gp => self.handle_gp_ref(frame, on_response),
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    emit_rpc_error(rpc_err::SUBSYSTEM_NOT_SUPPORTED, frame, on_response);
                }
            }
        }
    }

    fn build_form_network_action_ref(&self) -> ZnpActionRef<'static> {
        let network_key = self.read_configured_network_key();
        let channel_mask = if self.primary_channel_mask != 0 {
            self.primary_channel_mask
        } else if self.secondary_channel_mask != 0 {
            self.secondary_channel_mask
        } else {
            DEFAULT_CHANNEL_MASK
        };
        ZnpActionRef::FormNetwork {
            channel_mask,
            pan_id: self.pan_id,
            extended_pan_id: self.extended_pan_id,
            network_key,
        }
    }
}

#[inline(never)]
fn emit_status_srsp(
    subsys: MtSubsys,
    cmd1: u8,
    status: u8,
    on_response: &mut dyn FnMut(MtFrameRef<'_>),
) {
    let buf = [status];
    on_response(MtFrameRef::srsp(subsys, cmd1, &buf));
}

#[cold]
#[inline(never)]
fn emit_rpc_error(err_code: u8, req: MtFrameRef<'_>, on_response: &mut dyn FnMut(MtFrameRef<'_>)) {
    let buf = [err_code, req.cmd0(), req.cmd1];
    on_response(MtFrameRef::srsp(MtSubsys::RpcError, 0x00, &buf));
}

/// Extract the lowest IEEE 802.15.4 channel (11..=26) set in `mask`.
#[inline]
const fn first_channel_from_mask(mask: u32) -> Option<u8> {
    let valid = mask & 0x07FF_F800; // bits 11..=26
    if valid == 0 {
        None
    } else {
        Some(valid.trailing_zeros() as u8)
    }
}

/// Static 110-byte unaligned Z-Stack 3.x NIB template with fixed default fields.
const NIB_TEMPLATE: [u8; 110] = {
    let mut nib = [0u8; 110];
    nib[1] = 5; // PassiveAckTimeout
    nib[2] = 2; // MaxBroadcastRetries
    nib[3] = 20; // MaxChildren
    nib[4] = 20; // MaxDepth
    nib[5] = 6; // MaxRouters
    nib[7] = 30; // BroadcastDeliveryTime
    nib[9] = 3; // RouteDiscRetries
    nib[11] = 1; // SecureAllFrames
    nib[13] = 1; // SymLink
    nib[14] = 0x8F; // CapabilityFlags (Coordinator, FFD, mains, rxOnWhenIdle, allocAddr)
    nib[15] = 0xF4; // TransactionPersistenceTime (0x01F4 LE)
    nib[16] = 0x01;
    nib[17] = 2; // nwkProtocolVersion (Zigbee PRO)
    nib[18] = 13; // RouteDiscoveryTime
    nib[19] = 30; // RouteExpiryTime
    nib[35] = 8; // nwkState (NWK_ROUTER)
    nib[40] = 15; // beaconOrder
    nib[41] = 15; // superFrameOrder
    nib[42] = 5; // scanDuration
    nib[44] = 1; // allocatedRouterAddresses (1u32 LE)
    nib[48] = 1; // allocatedEndDeviceAddresses (1u32 LE)
    nib[61] = 1; // nwkKeyLoaded
    nib[98] = 15; // nwkLinkStatusPeriod
    nib[99] = 3; // nwkRouterAgeLimit
    nib[101] = 1; // nwkIsConcentrator
    nib[103] = 10; // nwkConcentratorRadius
    nib[104] = 1; // nwkAllFresh
    nib
};

/// Update live runtime fields in a 110-byte unaligned Z-Stack 3.x Network Information Base
/// (`NV_NIB` = `0x0021`) in-place, preserving restored fields such as `nwkUpdateId` and
/// `nwkManagerAddr`.
#[allow(clippy::too_many_arguments)]
fn update_unaligned_nib(
    nib: &mut [u8; 110],
    short_addr: u16,
    coord_ieee: [u8; 8],
    pan_id: u16,
    extended_pan_id: [u8; 8],
    channel: u8,
    primary_channel_mask: u32,
    security_level: u8,
) {
    nib[12] = security_level; // SecurityLevel
    nib[20..22].copy_from_slice(&short_addr.to_le_bytes()); // nwkDevAddress
    nib[22] = channel; // nwkLogicalChannel
    nib[25..33].copy_from_slice(&coord_ieee); // nwkCoordExtAddress
    nib[33..35].copy_from_slice(&pan_id.to_le_bytes()); // nwkPanId
    let chan_mask = if (11..=26).contains(&channel) {
        let active_bit = 1u32 << channel;
        if (primary_channel_mask & active_bit) != 0 {
            primary_channel_mask
        } else {
            active_bit
        }
    } else {
        DEFAULT_CHANNEL_MASK
    };
    nib[36..40].copy_from_slice(&chan_mask.to_le_bytes()); // channelList
    nib[53..61].copy_from_slice(&extended_pan_id); // extendedPANID
    nib[61] = 1; // nwkKeyLoaded
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ieee_for(id: u16) -> [u8; 8] {
        let mut ieee = [0xAAu8; 8];
        ieee[0..2].copy_from_slice(&id.to_le_bytes());
        ieee
    }

    fn send_af_register(server: &mut ZnpServer<InMemoryNvStore>, endpoint: u8) -> u8 {
        let req = AfRegisterReq {
            endpoint,
            app_prof_id: 0x0104,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![],
            out_clusters: vec![],
        };
        let out = server.handle_frame(&req.to_frame());
        assert_eq!(out.responses.len(), 1);
        assert_eq!(out.responses[0].subsys, MtSubsys::Af);
        assert_eq!(out.responses[0].cmd1, af_cmd::REGISTER);
        out.responses[0].payload[0]
    }

    fn send_af_delete(server: &mut ZnpServer<InMemoryNvStore>, endpoint: u8) -> u8 {
        let frame = MtFrame::sreq(MtSubsys::Af, af_cmd::DELETE, vec![endpoint]);
        let out = server.handle_frame(&frame);
        assert_eq!(out.responses.len(), 1);
        assert_eq!(out.responses[0].subsys, MtSubsys::Af);
        assert_eq!(out.responses[0].cmd1, af_cmd::DELETE);
        out.responses[0].payload[0]
    }

    #[test]
    fn assoc_devices_smart_eviction_prefers_other_and_unknown_over_one_hop() {
        let mut server = ZnpServer::new(InMemoryNvStore::new(), [0x11; 8]);
        #[cfg(not(all(feature = "nv-compact", not(feature = "nv-full"))))]
        assert_eq!(MAX_ASSOC_DEVICES, 118);
        #[cfg(all(feature = "nv-compact", not(feature = "nv-full")))]
        assert_eq!(MAX_ASSOC_DEVICES, 64);

        for i in 1..=(MAX_ASSOC_DEVICES as u16) {
            server.register_device_addr(ieee_for(i), i);
            match i {
                // Oldest entries are 1-hop core routers/children.
                1..=10 => server.set_assoc_node_relation(i, 0x05),
                // Multi-hop / "other" entry.
                11 => server.set_assoc_node_relation(i, 0x06),
                // Unknown (`None`) relation entry: intentionally left unset.
                12 => {}
                // Remaining entries are 1-hop neighbors/children.
                _ => server.set_assoc_node_relation(i, 0x03),
            }
        }
        assert_eq!(server.assoc_devices().len(), MAX_ASSOC_DEVICES);

        // 1st overflow: must evict oldest 0x06/None entry (0x000B), preserving 0x0001.
        assert_eq!(
            server.register_device_addr_evicted(ieee_for(0x1001), 0x1001),
            Some(0x000B)
        );
        server.set_assoc_node_relation(0x1001, 0x05);
        assert_eq!(server.assoc_devices().len(), MAX_ASSOC_DEVICES);
        assert!(server.assoc_devices().contains(&0x0001));
        assert!(!server.assoc_devices().contains(&0x000B));
        assert!(server.assoc_devices().contains(&0x000C));
        assert!(server.assoc_devices().contains(&0x1001));
        assert_eq!(server.assoc_relation_get(0x000B), None);
        assert_eq!(
            server.addr_mgr_get(u64::from_le_bytes(ieee_for(0x000B))),
            None
        );

        // 2nd overflow: must evict the remaining None entry (0x000C), still preserving 0x0001.
        assert_eq!(
            server.register_device_addr_evicted(ieee_for(0x1002), 0x1002),
            Some(0x000C)
        );
        server.set_assoc_node_relation(0x1002, 0x05);
        assert_eq!(server.assoc_devices().len(), MAX_ASSOC_DEVICES);
        assert!(server.assoc_devices().contains(&0x0001));
        assert!(!server.assoc_devices().contains(&0x000C));
        assert!(server.assoc_devices().contains(&0x1002));
        assert_eq!(
            server.addr_mgr_get(u64::from_le_bytes(ieee_for(0x000C))),
            None
        );

        // 3rd overflow: all 118 entries are now 1-hop; fallback must evict oldest (0x0001).
        assert_eq!(
            server.register_device_addr_evicted(ieee_for(0x1003), 0x1003),
            Some(0x0001)
        );
        assert_eq!(server.assoc_devices().len(), MAX_ASSOC_DEVICES);
        assert!(!server.assoc_devices().contains(&0x0001));
        assert!(server.assoc_devices().contains(&0x0002));
        assert!(server.assoc_devices().contains(&0x1003));
        assert_eq!(server.assoc_relation_get(0x0001), None);
        assert_eq!(
            server.addr_mgr_get(u64::from_le_bytes(ieee_for(0x0001))),
            None
        );
    }

    #[test]
    fn af_register_enforces_max_af_endpoints_cap() {
        let mut server = ZnpServer::new(InMemoryNvStore::new(), [0x22; 8]);
        #[cfg(not(all(feature = "nv-compact", not(feature = "nv-full"))))]
        assert_eq!(MAX_AF_ENDPOINTS, 32);
        #[cfg(all(feature = "nv-compact", not(feature = "nv-full")))]
        assert_eq!(MAX_AF_ENDPOINTS, 16);

        for ep in 1..=(MAX_AF_ENDPOINTS as u8) {
            assert_eq!(
                send_af_register(&mut server, ep),
                ZnpStatus::Success.as_u8(),
                "endpoint {ep} should register"
            );
        }
        assert_eq!(server.endpoints().len(), MAX_AF_ENDPOINTS);

        // Next new endpoint beyond MAX_AF_ENDPOINTS must fail with MemError (0x10).
        let overflow_ep = (MAX_AF_ENDPOINTS as u8) + 1;
        assert_eq!(
            send_af_register(&mut server, overflow_ep),
            ZnpStatus::MemError.as_u8()
        );
        assert_eq!(server.endpoints().len(), MAX_AF_ENDPOINTS);
        assert!(!server.endpoints().contains_key(&overflow_ep));

        // Re-registering an already-present endpoint at capacity still returns DuplicateEntry.
        assert_eq!(
            send_af_register(&mut server, 1),
            ZnpStatus::DuplicateEntry.as_u8()
        );
        assert_eq!(server.endpoints().len(), MAX_AF_ENDPOINTS);

        // Deleting one endpoint frees a slot for overflow_ep.
        assert_eq!(send_af_delete(&mut server, 1), ZnpStatus::Success.as_u8());
        assert_eq!(
            send_af_register(&mut server, overflow_ep),
            ZnpStatus::Success.as_u8()
        );
        assert_eq!(server.endpoints().len(), MAX_AF_ENDPOINTS);
        assert!(server.endpoints().contains_key(&overflow_ep));
    }

    #[test]
    fn set_primary_channel_mask_updates_mask_and_nv_chanlist() {
        let mut server = ZnpServer::new(InMemoryNvStore::new(), [0x44; 8]);
        let new_mask: u32 = (1 << 15) | (1 << 20);
        server.set_primary_channel_mask(new_mask);
        assert_eq!(server.primary_channel_mask(), new_mask);
        let mut buf = [0u8; 4];
        assert_eq!(
            server
                .nv()
                .get_into(NV_SYS_ID_OSAL, NV_CHANLIST, NV_OSAL_SUB_ID, &mut buf),
            Some(4)
        );
        assert_eq!(u32::from_le_bytes(buf), new_mask);

        // Invalid masks (zero or out-of-band bits) must be ignored.
        server.set_primary_channel_mask(0);
        assert_eq!(server.primary_channel_mask(), new_mask);
        server.set_primary_channel_mask(1 << 30);
        assert_eq!(server.primary_channel_mask(), new_mask);
    }

    #[test]
    fn feature_caps_and_gp_gating_match_profile() {
        #[cfg(all(feature = "nv-compact", not(feature = "nv-full")))]
        {
            assert_eq!(MAX_AF_ENDPOINTS, 16);
            assert_eq!(MAX_ZDO_CALLBACKS, 32);
            assert_eq!(MAX_GROUPS, 16);
            assert_eq!(MAX_ASSOC_DEVICES, 64);
        }
        #[cfg(not(all(feature = "nv-compact", not(feature = "nv-full"))))]
        {
            assert_eq!(MAX_AF_ENDPOINTS, 32);
            assert_eq!(MAX_ZDO_CALLBACKS, 64);
            assert_eq!(MAX_GROUPS, 64);
            assert_eq!(MAX_ASSOC_DEVICES, 118);
        }

        let mut server = ZnpServer::new(InMemoryNvStore::new(), [0x33; 8]);
        let gp_req = MtFrame::sreq(MtSubsys::Gp, gp_cmd::DATA_REQ, vec![0x01; 23]);
        let out = server.handle_frame(&gp_req);
        assert_eq!(out.responses.len(), 1);
        assert_eq!(out.responses[0].cmd_type, MtCmdType::Srsp);
        #[cfg(feature = "green-power")]
        {
            assert_ne!(mt_cap::DEFAULT & mt_cap::GP, 0);
            assert_eq!(out.responses[0].subsys, MtSubsys::Gp);
            assert_eq!(
                out.responses[0].payload,
                vec![ZnpStatus::BufferFull.as_u8()]
            );
        }
        #[cfg(not(feature = "green-power"))]
        {
            assert_eq!(mt_cap::DEFAULT & mt_cap::GP, 0);
            assert_eq!(out.responses[0].subsys, MtSubsys::RpcError);
            assert_eq!(
                out.responses[0].payload,
                vec![
                    rpc_err::SUBSYSTEM_NOT_SUPPORTED,
                    gp_req.cmd0(),
                    gp_cmd::DATA_REQ
                ]
            );
        }
    }
}
