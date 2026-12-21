// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regression tests for Wave 7 `zigbee-znp` fixes (`ZH-01`, `ZH-05`, `W4-09`).

use zigbee_znp::commands::AppCnfSetAllowRejoinTcPolicyReq;
use zigbee_znp::nv::NV_SYS_ID_ZSTACK;
use zigbee_znp::{
    app_cnf_cmd, sys_cmd, zdo_cmd, InMemoryNvStore, MtCmdType, MtFrame, MtSubsys, NvStore,
    SysNvWriteReq, SysResetReq, ZnpAction, ZnpServer, ZnpStatus,
};

const TEST_IEEE: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

#[test]
fn zh01_ext_route_disc_and_check_emit_actions_and_validate_len() {
    let mut server = ZnpServer::new(InMemoryNvStore::new(), TEST_IEEE);

    let disc = server.handle_frame(&MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::EXT_ROUTE_DISC,
        vec![0x78, 0x56, 0x01, 0x10],
    ));
    assert_eq!(disc.responses.len(), 1);
    assert_eq!(disc.responses[0].cmd_type, MtCmdType::Srsp);
    assert_eq!(disc.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        disc.actions,
        vec![ZnpAction::ExtRouteDisc {
            dst_addr: 0x5678,
            options: 0x01,
            radius: 0x10,
        }]
    );

    let chk = server.handle_frame(&MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::EXT_ROUTE_CHECK,
        vec![0x78, 0x56, 0x02, 0x03],
    ));
    assert_eq!(chk.responses.len(), 1);
    assert_eq!(chk.responses[0].cmd_type, MtCmdType::Srsp);
    assert_eq!(chk.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        chk.actions,
        vec![ZnpAction::ExtRouteCheck {
            dst_addr: 0x5678,
            rt_status: 0x02,
            options: 0x03,
        }]
    );

    for cmd1 in [zdo_cmd::EXT_ROUTE_DISC, zdo_cmd::EXT_ROUTE_CHECK] {
        let short = server.handle_frame(&MtFrame::sreq(MtSubsys::Zdo, cmd1, vec![0x78]));
        assert_eq!(
            short.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert!(short.actions.is_empty());
    }
}

#[test]
fn zh05_allow_rejoin_tc_policy_persists_and_resets_on_sys_reset() {
    let mut server = ZnpServer::new(InMemoryNvStore::new(), TEST_IEEE);
    assert_eq!(server.allow_rejoin_tc_policy(), None);

    let out_true =
        server.handle_frame(&AppCnfSetAllowRejoinTcPolicyReq { allow_rejoin: true }.to_frame());
    assert_eq!(
        out_true.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(
        out_true.actions,
        vec![ZnpAction::SetAllowRejoinTcPolicy(true)]
    );
    assert_eq!(server.allow_rejoin_tc_policy(), Some(true));

    let out_false = server.handle_frame(
        &AppCnfSetAllowRejoinTcPolicyReq {
            allow_rejoin: false,
        }
        .to_frame(),
    );
    assert_eq!(
        out_false.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(
        out_false.actions,
        vec![ZnpAction::SetAllowRejoinTcPolicy(false)]
    );
    assert_eq!(server.allow_rejoin_tc_policy(), Some(false));

    // Malformed payload must be rejected and preserve previous state.
    let bad = server.handle_frame(&MtFrame::sreq(
        MtSubsys::AppCnf,
        app_cnf_cmd::SET_ALLOWREJOIN_TC_POLICY,
        vec![],
    ));
    assert_eq!(
        bad.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
    assert_eq!(server.allow_rejoin_tc_policy(), Some(false));

    // SYS_RESET_REQ must reset allow_rejoin_tc_policy back to None.
    let _ = server.handle_frame(&SysResetReq { reset_type: 0x01 }.to_frame());
    assert_eq!(server.allow_rejoin_tc_policy(), None);
}

#[derive(Default)]
struct FaultyLenNv {
    inner: InMemoryNvStore,
    fail_try_len: bool,
}

impl NvStore for FaultyLenNv {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        self.inner.get(sys_id, item_id, sub_id)
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        self.inner.set(sys_id, item_id, sub_id, value);
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        self.inner.delete(sys_id, item_id, sub_id)
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.inner.len(sys_id, item_id, sub_id)
    }

    fn try_len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Result<Option<usize>, ()> {
        if self.fail_try_len && sys_id == NV_SYS_ID_ZSTACK && item_id == 0x0999 {
            return Err(());
        }
        self.inner.try_len(sys_id, item_id, sub_id)
    }
}

#[test]
fn w4_09_sys_nv_write_maps_io_err_unconditionally_to_nv_oper_failed() {
    let mut server = ZnpServer::new(FaultyLenNv::default(), TEST_IEEE);

    // Without I/O error: missing non-virtual item returns NvItemUninit.
    let req = SysNvWriteReq {
        sys_id: NV_SYS_ID_ZSTACK,
        item_id: 0x0999,
        sub_id: 0,
        offset: 0,
        value: vec![0xAA; 4],
    };
    let uninit = server.handle_frame(&req.to_frame());
    assert_eq!(uninit.responses[0].cmd1, sys_cmd::NV_WRITE);
    assert_eq!(
        uninit.responses[0].payload,
        vec![ZnpStatus::NvItemUninit.as_u8()]
    );

    // With I/O error on try_len: must return NvOperFailed (never NvItemUninit).
    server.nv_mut().fail_try_len = true;
    let err = server.handle_frame(&req.to_frame());
    assert_eq!(err.responses[0].cmd1, sys_cmd::NV_WRITE);
    assert_eq!(
        err.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );
}
