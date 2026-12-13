//! Targeted regression tests for Round 32 consolidated audit fixes in `zigbee-ncp` / `zigbee-znp`
//! (`KK8-1`, `KK8-2`).

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    bdb_mode, util_cmd, zdo_cmd, AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtFrame,
    MtSubsys, NvStore, SysOsalNvWriteReq, SysResetReq, UtilAddrMgrExtAddrLookupReq, ZnpServer,
    NV_CHANLIST, NV_EXTADDR, NV_EXTENDED_PAN_ID, NV_NIB, NV_OSAL_SUB_ID, NV_PANID, NV_PRECFGKEY,
    NV_STARTUP_OPTION, NV_SYS_ID_OSAL,
};

const TEST_PAN_ID: u16 = 0x2B4D;
const TEST_EXT_PAN: [u8; 8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
const TEST_CHANNEL: u8 = 20;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x32,
];

struct FaultyNv {
    inner: InMemoryNvStore,
    fail_extaddr: Arc<AtomicBool>,
    fail_nwk_cfg: Arc<AtomicBool>,
}

impl FaultyNv {
    fn new(
        inner: InMemoryNvStore,
        fail_extaddr: Arc<AtomicBool>,
        fail_nwk_cfg: Arc<AtomicBool>,
    ) -> Self {
        Self {
            inner,
            fail_extaddr,
            fail_nwk_cfg,
        }
    }

    fn is_blocked_read(&self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        if sys_id != NV_SYS_ID_OSAL || sub_id != NV_OSAL_SUB_ID {
            return false;
        }
        if item_id == NV_EXTADDR && self.fail_extaddr.load(Ordering::SeqCst) {
            return true;
        }
        if matches!(
            item_id,
            NV_PANID | NV_EXTENDED_PAN_ID | NV_CHANLIST | NV_NIB
        ) && self.fail_nwk_cfg.load(Ordering::SeqCst)
        {
            return true;
        }
        false
    }
}

impl NvStore for FaultyNv {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        if self.is_blocked_read(sys_id, item_id, sub_id) {
            return None;
        }
        self.inner.get(sys_id, item_id, sub_id)
    }

    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, dst: &mut [u8]) -> Option<usize> {
        if self.is_blocked_read(sys_id, item_id, sub_id) {
            return None;
        }
        self.inner.get_into(sys_id, item_id, sub_id, dst)
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        if self.is_blocked_read(sys_id, item_id, sub_id) {
            return None;
        }
        self.inner.len(sys_id, item_id, sub_id)
    }

    fn try_len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Result<Option<usize>, ()> {
        if self.is_blocked_read(sys_id, item_id, sub_id) {
            return Err(());
        }
        self.inner.try_len(sys_id, item_id, sub_id)
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        self.inner.set(sys_id, item_id, sub_id, value);
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        self.inner.delete(sys_id, item_id, sub_id)
    }
}

/// KK8-1: When `NV_PANID`/`NV_EXTENDED_PAN_ID`/`NV_CHANLIST`/`NV_NIB` fail to read at
/// `ZnpServer::new()`, `set_network_formed()` must NOT clobber persisted values while unreconciled,
/// `ZDO_EXT_NWK_INFO`/`UTIL_GET_NV_INFO`/network-formation must reconcile once NV recovers, and
/// `ZigbeeNcp::handle_form_network` must block snapshot overwrites while unreconciled.
#[test]
fn kk8_1_nwk_cfg_boot_io_err_fail_closed_and_reconcile() {
    let real_ieee = 0x0012_4B00_3208_0001u64.to_le_bytes();
    let chan_mask = (1u32 << TEST_CHANNEL).to_le_bytes();

    let mut base = InMemoryNvStore::new();
    base.set_osal(NV_EXTADDR, &real_ieee);
    base.set_osal(NV_PANID, &TEST_PAN_ID.to_le_bytes());
    base.set_osal(NV_EXTENDED_PAN_ID, &TEST_EXT_PAN);
    base.set_osal(NV_CHANLIST, &chan_mask);
    base.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);

    let fail_extaddr = Arc::new(AtomicBool::new(false));
    let fail_nwk_cfg = Arc::new(AtomicBool::new(true));
    let mut server = ZnpServer::new(
        FaultyNv::new(base, fail_extaddr.clone(), fail_nwk_cfg.clone()),
        real_ieee,
    );

    // While NV_PANID/NV_EXTENDED_PAN_ID/NV_CHANLIST/NV_NIB still fail, set_network_formed must
    // NOT clobber persisted NV items with default values.
    let _ = server.set_network_formed(0x1111, [0x99; 8], 11);
    fail_nwk_cfg.store(false, Ordering::SeqCst);
    assert_eq!(
        server.nv().get_osal(NV_PANID).as_deref(),
        Some(&TEST_PAN_ID.to_le_bytes()[..]),
        "KK8-1: set_network_formed must not overwrite NV_PANID while nwk_cfg_needs_reconcile"
    );
    assert_eq!(
        server.nv().get_osal(NV_EXTENDED_PAN_ID).as_deref(),
        Some(&TEST_EXT_PAN[..]),
        "KK8-1: set_network_formed must not overwrite NV_EXTENDED_PAN_ID while nwk_cfg_needs_reconcile"
    );
    assert_eq!(
        server.nv().get_osal(NV_CHANLIST).as_deref(),
        Some(&chan_mask[..]),
        "KK8-1: set_network_formed must not overwrite NV_CHANLIST while nwk_cfg_needs_reconcile"
    );
    assert!(
        server.nv().get_osal(NV_NIB).is_none(),
        "KK8-1: set_network_formed must not write NV_NIB while nwk_cfg_needs_reconcile"
    );

    // Once NV recovers, ZDO_EXT_NWK_INFO must reconcile and report the persisted PAN/ExtPAN/channel!
    let req = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_NWK_INFO, Vec::new());
    let out = server.handle_frame(&req);
    let rsp = out
        .responses
        .iter()
        .find(|r| r.subsys == MtSubsys::Zdo && r.cmd1 == zdo_cmd::EXT_NWK_INFO)
        .expect("ZDO_EXT_NWK_INFO SRSP");
    let got_pan = u16::from_le_bytes([rsp.payload[3], rsp.payload[4]]);
    assert_eq!(
        got_pan, TEST_PAN_ID,
        "KK8-1: ZDO_EXT_NWK_INFO must reconcile NV_PANID"
    );
    assert_eq!(
        &rsp.payload[7..15],
        &TEST_EXT_PAN,
        "KK8-1: ZDO_EXT_NWK_INFO must reconcile NV_EXTENDED_PAN_ID"
    );
    assert_eq!(
        rsp.payload[23], TEST_CHANNEL,
        "KK8-1: ZDO_EXT_NWK_INFO must reconcile NV_CHANLIST"
    );

    // Also test ZigbeeNcp::handle_form_network: while unreconciled, snapshot_write_blocked is true
    // (no snapshot persisted on tick); once cleared, re-formation reconciles real PAN/channel.
    let mut base2 = InMemoryNvStore::new();
    base2.set_osal(NV_EXTADDR, &real_ieee);
    base2.set_osal(NV_PANID, &TEST_PAN_ID.to_le_bytes());
    base2.set_osal(NV_EXTENDED_PAN_ID, &TEST_EXT_PAN);
    base2.set_osal(NV_CHANLIST, &chan_mask);
    base2.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);

    let fail_ext2 = Arc::new(AtomicBool::new(false));
    let fail_nwk2 = Arc::new(AtomicBool::new(true));
    let mut ncp = ZigbeeNcp::new(
        FaultyNv::new(base2, fail_ext2, fail_nwk2.clone()),
        u64::from_le_bytes(real_ieee),
        None,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        1_000_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
    ncp.host_mut()
        .unwrap()
        .import_backup_device(0x4101, 0x0015_8D00_4101_0001, Some([0xAA; 16]));
    ncp.tick(70_000_000);
    assert!(
        ncp.server().nv().get(0xFE, 0x0001, 0x0000).is_none(),
        "KK8-1: snapshot writes must stay blocked while nwk_cfg_needs_reconcile is unresolved"
    );

    // Recover NV and re-form -> must reconcile persisted PAN_ID and channel!
    fail_nwk2.store(false, Ordering::SeqCst);
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        71_000_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
    assert_eq!(ncp.host().unwrap().config().pan_id, TEST_PAN_ID);
    assert_eq!(ncp.host().unwrap().config().channel, TEST_CHANNEL);
}

/// KK8-2: `UTIL_GET_DEVICE_INFO`, `UTIL_GET_NV_INFO`, `UTIL_ADDRMGR_EXT_ADDR_LOOKUP`, and
/// `SYS_RESET_REQ(clear_config)` must call `reconcile_extaddr()` before reading `self.ieee_addr`.
#[test]
fn kk8_2_util_and_sys_reset_reconcile_extaddr() {
    let real_ieee = 0x0012_4B00_CAFE_BABEu64.to_le_bytes();
    let fallback_ieee = 0x0012_4B00_0000_0001u64.to_le_bytes();

    // Helper to create a ZnpServer whose NV_EXTADDR failed at boot, then recover NV.
    let make_recovered_server = || {
        let mut base = InMemoryNvStore::new();
        base.set_osal(NV_EXTADDR, &real_ieee);
        let fail_ext = Arc::new(AtomicBool::new(true));
        let fail_nwk = Arc::new(AtomicBool::new(false));
        let server = ZnpServer::new(
            FaultyNv::new(base, fail_ext.clone(), fail_nwk),
            fallback_ieee,
        );
        assert_eq!(server.ieee_addr(), fallback_ieee);
        fail_ext.store(false, Ordering::SeqCst);
        server
    };

    // 1. UTIL_GET_DEVICE_INFO
    let mut s1 = make_recovered_server();
    let out1 = s1.handle_frame(&MtFrame::sreq(
        MtSubsys::Util,
        util_cmd::GET_DEVICE_INFO,
        Vec::new(),
    ));
    assert_eq!(
        &out1.responses[0].payload[1..9],
        &real_ieee,
        "KK8-2: UTIL_GET_DEVICE_INFO must reconcile NV_EXTADDR"
    );

    // 2. UTIL_GET_NV_INFO
    let mut s2 = make_recovered_server();
    let out2 = s2.handle_frame(&MtFrame::sreq(
        MtSubsys::Util,
        util_cmd::GET_NV_INFO,
        Vec::new(),
    ));
    assert_eq!(
        &out2.responses[0].payload[1..9],
        &real_ieee,
        "KK8-2: UTIL_GET_NV_INFO must reconcile NV_EXTADDR"
    );

    // 3. UTIL_ADDRMGR_EXT_ADDR_LOOKUP
    let mut s3 = make_recovered_server();
    let lookup_req = UtilAddrMgrExtAddrLookupReq {
        ext_addr: real_ieee,
    }
    .to_frame();
    let out3 = s3.handle_frame(&lookup_req);
    let got_short =
        u16::from_le_bytes([out3.responses[0].payload[0], out3.responses[0].payload[1]]);
    assert_eq!(
        got_short, 0x0000,
        "KK8-2: UTIL_ADDRMGR_EXT_ADDR_LOOKUP must reconcile NV_EXTADDR and resolve coordinator to 0x0000"
    );

    // 4. SYS_RESET_REQ(clear_config)
    let mut s4 = make_recovered_server();
    let _ = s4.handle_frame(
        &SysOsalNvWriteReq {
            id: NV_STARTUP_OPTION,
            offset: 0,
            value: vec![0x01], // STARTOPT_CLEAR_CONFIG
        }
        .to_frame(),
    );
    let _ = s4.handle_frame(&SysResetReq { reset_type: 0x01 }.to_frame());
    assert_eq!(
        s4.extended_pan_id(),
        real_ieee,
        "KK8-2: SYS_RESET_REQ(clear_config) must reconcile NV_EXTADDR before setting extended_pan_id"
    );
    assert_eq!(s4.ieee_addr(), real_ieee);
}
