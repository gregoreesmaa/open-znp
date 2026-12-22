# SPDX-License-Identifier: MIT OR Apache-2.0
"""Zero-hardware dual-client E2E compatibility test suite for zigbee-ncp-host.

Runs real ``zigpy`` + ``zigpy-znp`` (ZHA) and a raw Z2M (``zigbee-herdsman``)
ZNP wire client over TCP against ``zigbee-ncp-host`` backed by the async
``MockSpinelRcpServer`` (Spinel IID 1, HDLC-Lite + AES-128-CCM* Zigbee peer
simulator).

Test matrix:
  T1: ControllerApplication.probe(), SYS.Ping, SYS.Version, SYS.ResetReq,
      UTIL.AssocFindDevice, SYS.SetTxPower
  T2: Fresh startup(auto_form=True), AF.Register, restart zigbee-ncp-host with
      same --nv-file, startup(auto_form=False), load_network_info(load_devices=True),
      migrate_nvram() idempotency
  T3: Z2M open-coordinator-backup v1 JSON restore round-trip (empty
      stack_specific.zstack: {}, devices + link keys + FC bump + tclk_seed)
  T4: Live Z2M -> ZHA reuse_settings NVRAM migration (NV pre-populated in Z2M
      format, then zigpy-znp boots with empty zigbee.db and auto_form=False)
  T5: Multi-manufacturer device migration & interview (Aqara W500 router +
      activePower=234 report, IKEA INSPELNING router, IKEA RODRET sleepy
      EndDevice + OnOff toggle, Philips/Signify LWA024 router on EP 11 + OnOff)
  T6: permit_join(60) -> permit_join(0) (no duplicate TX / clean MgmtPermitJoinRsp),
      watchdog_feed(), ZDO.MgmtLqiReq / Node_Desc_req to 0x0000, clean shutdown()
  T7: Z2M (zigbee-herdsman) wire-protocol regression suite (SYS.OSALNVRead/WriteExt,
      BDBStartCommissioning, typed ZDO.ActiveEpReq/NodeDescReq/BindReq,
      AF.DataRequest broadcast AF.DataConfirm, AF.IncomingMsg 3-byte trailer,
      SYS.SetTxPower)
  T8: ZHA (zigpy-znp) Groupcast (AddrMode.Group, dst_ep=None/0) -> PROFILE_HA + AF.DataConfirm
  T9: D1/D2 dual-client ZDO & 3-hop source routing (AF.DataRequestSrcRtg reversal,
      empty SourceRoute bypass, 0-hop Route Record -> ZDO.SrcRtgInd([]) + ExtRouteChk,
      Z2M cached routing, ZDO.ExtRouteDisc options/radius, malformed relay rejection)
  T10: D3 dual-client inbound groupcast (WasBroadcast=0) & broadcast fanout +
       outbound broadcast (0xFFFD/0xFFFC valid, 0xFFFE/0xFFF8 INVALID_PARAM)
  T11: D4 dual-client transmit options (ZHA ACK_REQUEST 0x30/radius=0 vs Z2M non-ACK
       0x00/radius=30/0xE9 NO_ACK), AF_OPT_EN_SECURITY (0x40) fail-closed, SKIP_ROUTING (0x80)
  T12: D5 sleepy child 0xF0 recovery, UTIL.AssocAdd/AssocGetWithAddress/AssocRemove
       round-trip, AF.DataRequestExt(mode=0x00) SRSP UnsupportedMode
  T13: D6 unaligned struct sizes (28B/29B/21B/110B/322B), 500B chunked 16-bit & 8-bit
       OSALNVWriteExt across restart, ClearState|ClearConfig clearing NV_ITEM_HOST_FC
  T14: D7 multi-channel backup restore with is_child=True, pre-start & post-start
       load_network_info fidelity, NV_NWK_ACTIVE_KEY_INFO vs NV_PRECFGKEY precedence,
       BDBAddInstallCode format=0x01 & 0x02 + invalid IEEE/CRC rejection
  T15: D8 energy scan immediate 0x84 (ZHA 0x0038 & Z2M 0x2537), 0xFF mask+manager NV
       persistence, BDBSetChannel out-of-band rejection & BDBStartCommissioning modes
  T16: D9 skip_bootloader (256x0xEF + SYS.Ping < 0.5s), SYS.ResetReq + immediate close
       FC persistence, AF_INTER_PAN_CTL(Set, 25) + partial MT frame + abrupt TCP drop
       restoring home Ch 15, 5x watchdog_feed() < 0.5s during concurrent burst
  T17: SUPPRESS_ROUTE_DISC_NETWORK (0x20) -> immediate NWK_NO_ROUTE (0xCD) with zero RF
       retries + AF.DataRequestSrcRtg(Relays=[]) bypasses 0xCD and transmits OTA cleanly
  T18: AF.DataRequest with ENABLE_SECURITY (0x40) -> synchronous ApsSecurityFail (0xAD)
       and zero OTA TX without TCLK; Success SRSP + APS-encrypted frame (FCF security=1)
       on the air with verified TCLK
  T19: 10 rapid unique-seq IKEA RODRET APS Groupcast presses (< 2s) all arrive at
       zigpy-znp without silent drops beyond #6 + 11th duplicate NWK seq deduplicated
  T20: NWK_CMD_NETWORK_REPORT (0x09, PAN ID conflict) -> encrypted broadcast
       NWK_CMD_NETWORK_UPDATE (0x0A) with fresh non-colliding PAN ID
  T21: Full ZDO_EXT_UPDATE_NWK_KEY (0x254E) -> ZDO_EXT_SWITCH_NWK_KEY (0x254F)
       key rotation E2E: Transport-Key + Switch-Key OTA, new-key TX with reset FC (1),
       and old-key RX decryption during transition
  T22: ZDO_EXT_SEC_APS_REMOVE_REQ (0x2551) sends APS-encrypted Remove-Device (0x07)
       to parent router under verified TCLK
  T23: ZDO_EXT_ROUTE_CHECK (0x2546) rejects broadcast (0xFFFF -> InvalidParam),
       rejects dead asymmetric first-hop (outgoing_cost == 0 -> Failure), and
       accepts healthy neighbor/source-route (Success)
  T24: Outbound APS fragmentation TX (200 B acknowledged ZCL payload -> 3 blocks
       on the air -> fragmented APS ACKs -> single AF_DATA_CONFIRM(Success))
  T25: Coordinator ED scan via Spinel (RADIO_CAPS_ENERGY_SCAN + MacScanState=2 ->
       MAC_ENERGY_SCAN_RESULT dBm histogram + MacScanState=0 -> Status=SUCCESS
       with non-zero mapped ED values on both AF ZDO 0x0038 and MT ZDO 0x2537)
  T26: Remaining Z-Stack MT commands E2E (APP_CNF_SET_ALLOWREJOIN_TC_POLICY 0x2F03,
       ZDO_EXT_COUNT_ALL_GROUPS 0x254C, ZDO_EXT_FIND_ALL_GROUPS_ENDPOINT 0x2549,
       ZDO_EXT_REMOVE_ALL_GROUPS 0x2548, SYS_RANDOM 0x210C, UTIL_ASSOC_COUNT 0x2748)
  T27: Hardware-CRC zeroed-FCS (0x00, 0x00) Spinel StreamRaw RX regression test
       (mimics real Silicon Labs SL-OPENTHREAD/2.7.2.0 RCP: Device_annce, full
       ZDO/ZCL interview, and ZCL attribute report with trailing 0x00, 0x00 FCS)
"""

from __future__ import annotations

import asyncio
import os
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Optional

import pytest
import zigpy.backups
import zigpy.types as zigpy_t
import zigpy.zcl.clusters.general as zcl_general
import zigpy.zcl.clusters.homeautomation as zcl_ha
import zigpy_znp.commands as c
import zigpy_znp.config as znp_conf
import zigpy_znp.types as t
from zigpy_znp.api import ZNP
from zigpy_znp.zigbee.application import ControllerApplication

from cryptography.hazmat.primitives.ciphers.aead import AESCCM

from mock_spinel_rcp import (
    SPINEL_STATUS_NO_ACK,
    EndpointDescriptor,
    MockSpinelRcpServer,
    VirtualZigbeeDevice,
    build_aps_data,
    build_mac_data_frame,
    encrypt_nwk_frame,
)

COORDINATOR_IEEE_INT = 0x0012_4B00_0000_0001
COORDINATOR_IEEE_HEX = f"{COORDINATOR_IEEE_INT:016x}"


# ---------------------------------------------------------------------------
# Binary discovery, port allocation, and zigbee-ncp-host process harness
# ---------------------------------------------------------------------------


def find_ncp_host_binary() -> Path:
    env_bin = os.environ.get("ZIGBEE_NCP_HOST_BIN")
    if env_bin:
        p = Path(env_bin)
        if p.is_file():
            return p
        raise FileNotFoundError(f"ZIGBEE_NCP_HOST_BIN does not exist: {p}")

    repo_root = Path(__file__).resolve().parents[2]
    exe = ".exe" if sys.platform == "win32" else ""
    candidates = [
        repo_root / "target" / "debug" / f"zigbee-ncp-host{exe}",
        repo_root / "target" / "release" / f"zigbee-ncp-host{exe}",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    raise FileNotFoundError(
        "zigbee-ncp-host binary not found. Build it with "
        "`cargo build -p zigbee-ncp --bin zigbee-ncp-host` or set ZIGBEE_NCP_HOST_BIN."
    )


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def wait_for_tcp_ready(host: str, port: int, timeout: float = 5.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    last_err: Optional[Exception] = None
    while asyncio.get_running_loop().time() < deadline:
        try:
            reader, writer = await asyncio.open_connection(host, port)
            writer.close()
            await writer.wait_closed()
            return
        except OSError as exc:
            last_err = exc
            await asyncio.sleep(0.05)
    raise TimeoutError(f"Timed out waiting for {host}:{port} ({last_err})")


class NcpHostHarness:
    """Manages MockSpinelRcpServer + zigbee-ncp-host subprocess lifecycle."""

    def __init__(
        self,
        nv_file: Path,
        coordinator_ieee: int = COORDINATOR_IEEE_INT,
        network_key: Optional[bytes] = None,
        advertise_energy_scan: bool = False,
        energy_scan_dbm: Optional[dict[int, int]] = None,
        zero_rx_fcs: bool = False,
    ) -> None:
        self.nv_file = nv_file
        self.coordinator_ieee = coordinator_ieee
        self.rcp = MockSpinelRcpServer(
            coordinator_ieee=coordinator_ieee,
            network_key=network_key,
            advertise_energy_scan=advertise_energy_scan,
            energy_scan_dbm=energy_scan_dbm,
            zero_rx_fcs=zero_rx_fcs,
        )
        self.znp_port: int = 0
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self._bin = find_ncp_host_binary()

    async def start(self) -> None:
        await self.rcp.start()
        await self._launch_proc()

    async def _launch_proc(self) -> None:
        self.znp_port = free_tcp_port()
        cmd = [
            str(self._bin),
            "--spinel",
            f"tcp://127.0.0.1:{self.rcp.port}",
            "--listen",
            f"127.0.0.1:{self.znp_port}",
            "--nv-file",
            str(self.nv_file),
            "--ieee",
            f"0x{self.coordinator_ieee:016x}",
        ]
        self.proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            await wait_for_tcp_ready("127.0.0.1", self.znp_port, timeout=6.0)
        except Exception:
            stderr = b""
            if self.proc.poll() is not None and self.proc.stderr is not None:
                stderr = self.proc.stderr.read()
            raise RuntimeError(
                f"zigbee-ncp-host failed to start (rc={self.proc.poll()}): {stderr.decode(errors='replace')}"
            )

    async def stop_proc(self, flush_wait_s: float = 0.45) -> None:
        if self.proc is None:
            return
        # Allow the 300ms NV_FLUSH_DEBOUNCE in zigbee-ncp-host to persist cleanly
        # before terminating the subprocess (important on Windows where terminate()
        # does not invoke Ctrl-C handlers).
        if flush_wait_s > 0:
            await asyncio.sleep(flush_wait_s)
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                await asyncio.to_thread(self.proc.wait, 3.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                await asyncio.to_thread(self.proc.wait, 2.0)
        self.proc = None

    async def restart(self) -> None:
        await self.stop_proc()
        await self._launch_proc()

    async def close(self) -> None:
        await self.stop_proc(flush_wait_s=0.0)
        await self.rcp.stop()

    async def __aenter__(self) -> NcpHostHarness:
        await self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()


def make_zigpy_config(
    znp_port: int,
    db_path: Path,
    extra: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "device": {
            "path": f"socket://127.0.0.1:{znp_port}",
        },
        "database_path": str(db_path),
        "ota": {"enabled": False},
        "topology_scan_enabled": False,
        "backup_enabled": False,
        "watchdog_enabled": False,
        "znp_config": {
            "tx_power": 10,
        },
    }
    if extra:
        cfg.update(extra)
    return cfg


# ---------------------------------------------------------------------------
# Raw ZNP MT TCP client (for Z2M wire-protocol regression & T4 NV setup)
# ---------------------------------------------------------------------------

SUBSYS_SYS = 0x01
SUBSYS_AF = 0x04
SUBSYS_ZDO = 0x05
SUBSYS_UTIL = 0x07
SUBSYS_APP_CNF = 0x0F

MT_SREQ = 0x20
MT_AREQ = 0x40
MT_SRSP = 0x60


def encode_mt_frame(cmd_type: int, subsys: int, cmd1: int, payload: bytes = b"") -> bytes:
    cmd0 = (cmd_type & 0xE0) | (subsys & 0x1F)
    length = len(payload)
    fcs = length ^ cmd0 ^ cmd1
    for b in payload:
        fcs ^= b
    return bytes([0xFE, length, cmd0, cmd1]) + payload + bytes([fcs])


class RawZnpClient:
    """Minimal async Z-Stack 3.x MT/ZNP TCP client mimicking zigbee-herdsman."""

    def __init__(self, host: str, port: int) -> None:
        self._host = host
        self._port = port
        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._rx_task: Optional[asyncio.Task[None]] = None
        self._srsp_waiters: list[tuple[int, int, asyncio.Future[bytes]]] = []
        self._areqs: asyncio.Queue[tuple[int, int, bytes]] = asyncio.Queue()

    async def connect(self) -> None:
        self._reader, self._writer = await asyncio.open_connection(self._host, self._port)
        self._rx_task = asyncio.create_task(self._rx_loop())

    async def close(self) -> None:
        if self._rx_task is not None:
            self._rx_task.cancel()
            try:
                await self._rx_task
            except asyncio.CancelledError:
                pass
            self._rx_task = None
        if self._writer is not None:
            self._writer.close()
            await self._writer.wait_closed()
            self._writer = None

    async def _rx_loop(self) -> None:
        assert self._reader is not None
        try:
            while True:
                b = await self._reader.readexactly(1)
                if b[0] != 0xFE:
                    continue
                hdr = await self._reader.readexactly(3)
                length, cmd0, cmd1 = hdr[0], hdr[1], hdr[2]
                rest = await self._reader.readexactly(length + 1)
                payload, fcs = rest[:-1], rest[-1]
                calc = length ^ cmd0 ^ cmd1
                for x in payload:
                    calc ^= x
                if calc != fcs:
                    continue
                ctype = cmd0 & 0xE0
                subsys = cmd0 & 0x1F
                if ctype == MT_SRSP:
                    for idx, (w_sub, w_cmd1, fut) in enumerate(self._srsp_waiters):
                        if w_sub == subsys and w_cmd1 == cmd1 and not fut.done():
                            self._srsp_waiters.pop(idx)
                            fut.set_result(payload)
                            break
                elif ctype == MT_AREQ:
                    await self._areqs.put((subsys, cmd1, payload))
        except (asyncio.CancelledError, asyncio.IncompleteReadError, ConnectionResetError):
            pass

    async def sreq(self, subsys: int, cmd1: int, payload: bytes = b"", timeout: float = 3.0) -> bytes:
        assert self._writer is not None
        fut: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()
        self._srsp_waiters.append((subsys, cmd1, fut))
        self._writer.write(encode_mt_frame(MT_SREQ, subsys, cmd1, payload))
        await self._writer.drain()
        return await asyncio.wait_for(fut, timeout=timeout)

    async def areq(self, subsys: int, cmd1: int, payload: bytes = b"") -> None:
        assert self._writer is not None
        self._writer.write(encode_mt_frame(MT_AREQ, subsys, cmd1, payload))
        await self._writer.drain()

    async def wait_areq(self, subsys: int, cmd1: int, timeout: float = 4.0) -> bytes:
        deadline = asyncio.get_running_loop().time() + timeout
        buffered: list[tuple[int, int, bytes]] = []
        try:
            while True:
                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    raise TimeoutError(f"Timed out waiting for AREQ subsys={subsys:#x} cmd1={cmd1:#x}")
                item = await asyncio.wait_for(self._areqs.get(), timeout=remaining)
                if item[0] == subsys and item[1] == cmd1:
                    return item[2]
                buffered.append(item)
        finally:
            for b in buffered:
                self._areqs.put_nowait(b)

    async def osal_nv_init_and_write(self, item_id: int, value: bytes) -> None:
        # SYS_OSAL_NV_ITEM_INIT (0x07): id(2) + len(2) + initLen(1) + initData
        rsp = await self.sreq(
            SUBSYS_SYS,
            0x07,
            struct.pack("<HHB", item_id, len(value), len(value)) + value,
        )
        assert rsp[0] in (0x00, 0x09), f"OSAL_NV_ITEM_INIT({item_id:#x}) failed: {rsp.hex()}"
        # SYS_OSAL_NV_WRITE_EXT (0x1D): id(2) + offset(2) + len(1) + value
        rsp = await self.sreq(
            SUBSYS_SYS,
            0x1D,
            struct.pack("<HHB", item_id, 0, len(value)) + value,
        )
        assert rsp[0] == 0x00, f"OSAL_NV_WRITE_EXT({item_id:#x}) failed: {rsp.hex()}"

    async def osal_nv_read_ext(self, item_id: int, offset: int = 0) -> tuple[int, bytes]:
        rsp = await self.sreq(SUBSYS_SYS, 0x1C, struct.pack("<HH", item_id, offset))
        status = rsp[0]
        if status != 0x00:
            return status, b""
        n = rsp[1]
        return status, rsp[2 : 2 + n]

    async def z2m_bootstrap_network(
        self,
        pan_id: int,
        ext_pan_id: int,
        channel: int,
        network_key: bytes,
    ) -> None:
        """Execute zigbee-herdsman's exact Z-Stack 3.x coordinator formation sequence."""
        # ZCD_NV_LOGICAL_TYPE = 0x00 (Coordinator)
        await self.osal_nv_init_and_write(0x0087, bytes([0x00]))
        # ZCD_NV_PANID
        await self.osal_nv_init_and_write(0x0083, struct.pack("<H", pan_id))
        # ZCD_NV_EXTENDED_PAN_ID & ZCD_NV_APS_USE_EXT_PANID
        await self.osal_nv_init_and_write(0x002D, struct.pack("<Q", ext_pan_id))
        await self.osal_nv_init_and_write(0x0047, struct.pack("<Q", ext_pan_id))
        # ZCD_NV_CHANLIST
        chan_mask = 1 << channel
        await self.osal_nv_init_and_write(0x0084, struct.pack("<I", chan_mask))
        # ZCD_NV_PRECFGKEY + ZCD_NV_PRECFGKEYS_ENABLE
        await self.osal_nv_init_and_write(0x0062, network_key)
        await self.osal_nv_init_and_write(0x0063, bytes([0x01]))
        # ZCD_NV_ZDO_DIRECT_CB = 1
        await self.osal_nv_init_and_write(0x008F, bytes([0x01]))
        # ZCD_NV_ZNP_HAS_CONFIGURED_ZSTACK3 = 0x55
        await self.osal_nv_init_and_write(0x0060, bytes([0x55]))

        # APP_CNF_BDB_SET_CHANNEL (primary=1, chan_mask) & (primary=0, 0)
        rsp = await self.sreq(SUBSYS_APP_CNF, 0x08, struct.pack("<BI", 1, chan_mask))
        assert rsp[0] == 0x00
        rsp = await self.sreq(SUBSYS_APP_CNF, 0x08, struct.pack("<BI", 0, 0))
        assert rsp[0] == 0x00

        # APP_CNF_BDB_START_COMMISSIONING (NETWORK_FORMATION = 0x04)
        rsp = await self.sreq(SUBSYS_APP_CNF, 0x05, bytes([0x04]))
        assert rsp[0] == 0x00

        # Wait for ZDO_STATE_CHANGE_IND with state == 0x09 (ZbCoord)
        while True:
            state_payload = await self.wait_areq(SUBSYS_ZDO, 0xC0, timeout=4.0)
            if state_payload and state_payload[0] == 0x09:
                break


# ---------------------------------------------------------------------------
# T1: probe(), SYS.Ping, SYS.Version, SYS.ResetReq, UTIL.AssocFindDevice, SetTxPower
# ---------------------------------------------------------------------------


async def test_t1_probe_and_core_znp_commands(tmp_path: Path) -> None:
    nv_file = tmp_path / "t1_nv.bin"
    async with NcpHostHarness(nv_file) as h:
        # 1. ControllerApplication.probe() over socket://
        probed = await ControllerApplication.probe({"path": f"socket://127.0.0.1:{h.znp_port}"})
        assert probed and isinstance(probed, dict)
        assert probed["path"] == f"socket://127.0.0.1:{h.znp_port}"

        # 2. Direct zigpy-znp ZNP client commands
        znp = ZNP(znp_conf.CONFIG_SCHEMA(make_zigpy_config(h.znp_port, tmp_path / "t1.db")))
        await znp.connect()
        try:
            ping = await znp.request(c.SYS.Ping.Req())
            assert ping.Capabilities != 0

            ver = await znp.request(c.SYS.Version.Req())
            assert ver.ProductId in (1, 2)  # Z-Stack 3.x
            assert ver.MajorRel >= 2

            # Soft reset returns SYS.ResetInd
            reset_ind = await znp.request_callback_rsp(
                request=c.SYS.ResetReq.Req(Type=t.ResetType.Soft),
                callback=c.SYS.ResetInd.Callback(partial=True),
            )
            assert reset_ind is not None

            # UTIL.AssocFindDevice(Index=0) succeeds (empty table on fresh NV)
            assoc = await znp.request(c.UTIL.AssocFindDevice.Req(Index=0))
            assert assoc is not None

            # SYS.SetTxPower(10) succeeds and updates mock RCP
            tx_rsp = await znp.request(c.SYS.SetTxPower.Req(TXPower=10))
            assert tx_rsp is not None
        finally:
            znp.close()


# ---------------------------------------------------------------------------
# T2: Fresh startup(auto_form=True), AF.Register, restart, load_network_info, migrate_nvram
# ---------------------------------------------------------------------------


async def test_t2_fresh_form_restart_load_and_migrate_nvram_idempotency(tmp_path: Path) -> None:
    nv_file = tmp_path / "t2_nv.bin"
    db_path = tmp_path / "t2_zigbee.db"

    async with NcpHostHarness(nv_file) as h:
        # First boot: auto_form=True (also runs AF.Register for all ZHA endpoints)
        app1 = ControllerApplication(make_zigpy_config(h.znp_port, db_path))
        await app1.startup(auto_form=True)
        try:
            net1 = app1.state.network_info
            node1 = app1.state.node_info
            assert net1.channel in range(11, 27)
            assert net1.pan_id != 0x0000
            assert net1.pan_id != 0xFFFF
            assert len(bytes(net1.network_key.key)) == 16
            assert node1.nwk == 0x0000
        finally:
            await app1.shutdown()

        # Restart zigbee-ncp-host with the exact same --nv-file
        await h.restart()

        # Second boot: auto_form=False + load_network_info(load_devices=True)
        app2 = ControllerApplication(make_zigpy_config(h.znp_port, db_path))
        await app2.startup(auto_form=False)
        try:
            await app2.load_network_info(load_devices=True)
            net2 = app2.state.network_info
            assert net2.pan_id == net1.pan_id
            assert net2.extended_pan_id == net1.extended_pan_id
            assert net2.channel == net1.channel
            assert bytes(net2.network_key.key) == bytes(net1.network_key.key)

            # migrate_nvram() must be idempotent when called repeatedly
            await app2._znp.migrate_nvram()
            await app2._znp.migrate_nvram()
            await app2.load_network_info(load_devices=True)
            assert app2.state.network_info.pan_id == net1.pan_id
            assert bytes(app2.state.network_info.network_key.key) == bytes(net1.network_key.key)
        finally:
            await app2.shutdown()


# ---------------------------------------------------------------------------
# T3: Z2M open-coordinator-backup v1 JSON restore round-trip
# ---------------------------------------------------------------------------


async def test_t3_z2m_open_coordinator_backup_restore_roundtrip(tmp_path: Path) -> None:
    nv_file = tmp_path / "t3_nv.bin"
    db_path = tmp_path / "t3_zigbee.db"

    nwk_key_hex = "01030507090b0d0f00020406080a0c0d"
    dev1_ieee = "00158d0001020304"
    dev2_ieee = "0017880105060708"
    link_key_1 = "112233445566778899aabbccddeeff00"
    link_key_2 = "aabbccddeeff00112233445566778899"

    z2m_backup_dict = {
        "metadata": {
            "format": "zigpy/open-coordinator-backup",
            "version": 1,
            "source": "zigbee-herdsman@2.0.0",
            "internal": {
                "date": "2026-12-13T10:00:00.000Z",
            },
        },
        "stack_specific": {
            "zstack": {},
        },
        "coordinator_ieee": COORDINATOR_IEEE_HEX,
        "pan_id": "1a62",
        "extended_pan_id": "dddddddddddddddd",
        "nwk_update_id": 2,
        "security_level": 5,
        "channel": 15,
        "channel_mask": [15],
        "network_key": {
            "key": nwk_key_hex,
            "sequence_number": 0,
            "frame_counter": 5000,
        },
        "devices": [
            {
                "nwk_address": "1234",
                "ieee_address": dev1_ieee,
                "is_child": False,
                "link_key": {
                    "key": link_key_1,
                    "tx_counter": 12,
                    "rx_counter": 34,
                },
            },
            {
                "nwk_address": "5678",
                "ieee_address": dev2_ieee,
                "is_child": True,
                "link_key": {
                    "key": link_key_2,
                    "tx_counter": 56,
                    "rx_counter": 78,
                },
            },
        ],
    }

    backup = zigpy.backups.NetworkBackup.from_open_coordinator_json(z2m_backup_dict)

    async with NcpHostHarness(nv_file) as h:
        app1 = ControllerApplication(make_zigpy_config(h.znp_port, db_path))
        await app1.startup(auto_form=True)
        try:
            await app1.backups.restore_backup(backup)
            post_restore_backup = await app1.backups.create_backup(load_devices=True)
            tclk_seed_1 = post_restore_backup.network_info.stack_specific.get("zstack", {}).get("tclk_seed")
            assert tclk_seed_1, "tclk_seed must be populated after restore_backup()"
        finally:
            await app1.shutdown()

        # Restart zigbee-ncp-host and verify persistence of restored state + tclk_seed + FC bump
        await h.restart()

        app2 = ControllerApplication(make_zigpy_config(h.znp_port, tmp_path / "t3_reopen.db"))
        await app2.startup(auto_form=False)
        try:
            await app2.load_network_info(load_devices=True)
            net = app2.state.network_info
            assert int(net.pan_id) == 0x1A62
            assert str(net.extended_pan_id).replace(":", "").lower() == "dddddddddddddddd"
            assert net.channel == 15
            assert bytes(net.network_key.key) == bytes.fromhex(nwk_key_hex)
            # Frame counter must be bumped past the backup's 5000 (zigpy-znp bumps by +2500)
            assert net.network_key.tx_counter >= 5000

            # Verify devices & link keys survived round-trip
            restored_ieees = {str(k).replace(":", "").lower() for k in net.nwk_addresses}
            assert dev1_ieee in restored_ieees
            assert dev2_ieee in restored_ieees
            key_partners = {str(k.partner_ieee).replace(":", "").lower() for k in net.key_table}
            assert dev1_ieee in key_partners
            assert dev2_ieee in key_partners

            # Verify tclk_seed persisted identically across restart
            tclk_seed_2 = net.stack_specific.get("zstack", {}).get("tclk_seed")
            assert tclk_seed_2 == tclk_seed_1
        finally:
            await app2.shutdown()


# ---------------------------------------------------------------------------
# T4: Live Z2M -> ZHA reuse_settings NVRAM migration
# ---------------------------------------------------------------------------


async def test_t4_live_z2m_to_zha_reuse_settings_migration(tmp_path: Path) -> None:
    nv_file = tmp_path / "t4_nv.bin"
    pan_id = 0x2B73
    ext_pan_id = 0x1122334455667788
    channel = 20
    nwk_key = bytes.fromhex("fedcba98765432100123456789abcdef")

    async with NcpHostHarness(nv_file) as h:
        # Phase 1: Pre-populate NV in Z2M (zigbee-herdsman) format
        z2m = RawZnpClient("127.0.0.1", h.znp_port)
        await z2m.connect()
        try:
            await z2m.z2m_bootstrap_network(
                pan_id=pan_id,
                ext_pan_id=ext_pan_id,
                channel=channel,
                network_key=nwk_key,
            )
        finally:
            await z2m.close()

        # Phase 2: ZHA (zigpy-znp) connects with a brand-new empty zigbee.db and auto_form=False
        empty_db = tmp_path / "t4_zha_empty.db"
        assert not empty_db.exists()

        app = ControllerApplication(make_zigpy_config(h.znp_port, empty_db))
        await app.startup(auto_form=False)
        try:
            await app.load_network_info(load_devices=True)
            net = app.state.network_info
            assert int(net.pan_id) == pan_id
            assert net.channel == channel
            assert bytes(net.network_key.key) == nwk_key
            assert str(net.extended_pan_id).replace(":", "").lower() == f"{ext_pan_id:016x}"
        finally:
            await app.shutdown()


# ---------------------------------------------------------------------------
# T5: Multi-Manufacturer Device Migration Tests (Aqara, IKEA x2, Philips)
# ---------------------------------------------------------------------------


async def _wait_device_initialized(
    app: ControllerApplication,
    ieee: zigpy_t.EUI64,
    timeout: float = 12.0,
) -> Any:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        dev = app.devices.get(ieee)
        if (
            dev is not None
            and dev.is_initialized
            and dev.manufacturer is not None
            and dev.model is not None
            and not getattr(dev, "initializing", False)
        ):
            return dev
        await asyncio.sleep(0.1)
    dev = app.devices.get(ieee)
    raise TimeoutError(
        f"Device {ieee} did not finish interview within {timeout}s "
        f"(present={dev is not None}, initialized={getattr(dev, 'is_initialized', None)}, "
        f"manuf={getattr(dev, 'manufacturer', None)}, model={getattr(dev, 'model', None)})"
    )


async def test_t5_multi_manufacturer_device_migration_and_persistence(tmp_path: Path) -> None:
    nv_file = tmp_path / "t5_nv.bin"
    db_path = tmp_path / "t5_zigbee.db"

    # 1. Aqara W500 (lumi.airrtc.aeu001) Router on EP 1
    aqara_dev = VirtualZigbeeDevice(
        short_addr=0x2001,
        ieee=0x54EF_4410_0001_0001,
        manufacturer="LUMI",
        model="lumi.airrtc.aeu001",
        logical_type=1,
        rx_on_when_idle=True,
        manufacturer_code=0x115F,
        endpoints={
            1: EndpointDescriptor(
                endpoint=1,
                profile_id=0x0104,
                device_id=0x0301,  # Thermostat
                in_clusters=[0x0000, 0x0003, 0x0006, 0x0201, 0x0B04],
                out_clusters=[0x0019],
            ),
        },
    )

    # 2. IKEA INSPELNING Smart plug Router on EP 1
    ikea_plug = VirtualZigbeeDevice(
        short_addr=0x2002,
        ieee=0x9035_EAFF_FE02_0002,
        manufacturer="IKEA of Sweden",
        model="INSPELNING Smart plug",
        logical_type=1,
        rx_on_when_idle=True,
        manufacturer_code=0x117C,
        endpoints={
            1: EndpointDescriptor(
                endpoint=1,
                profile_id=0x0104,
                device_id=0x010A,  # On/Off Plug-in Unit
                in_clusters=[0x0000, 0x0003, 0x0004, 0x0005, 0x0006, 0x0702, 0x0B04],
                out_clusters=[0x0019],
            ),
        },
    )

    # 3. IKEA RODRET wireless dimmer Sleepy EndDevice on EP 1 (parented via INSPELNING router)
    ikea_rodret = VirtualZigbeeDevice(
        short_addr=0x2003,
        ieee=0x9035_EAFF_FE03_0003,
        manufacturer="IKEA of Sweden",
        model="RODRET wireless dimmer",
        logical_type=2,
        rx_on_when_idle=False,
        parent_short=ikea_plug.short_addr,
        manufacturer_code=0x117C,
        endpoints={
            1: EndpointDescriptor(
                endpoint=1,
                profile_id=0x0104,
                device_id=0x0820,  # Non-Color Controller
                in_clusters=[0x0000, 0x0001, 0x0003],
                out_clusters=[0x0003, 0x0006, 0x0008],
            ),
        },
    )

    # 4. Philips / Signify LWA024 Router on EP 11
    philips_bulb = VirtualZigbeeDevice(
        short_addr=0x2004,
        ieee=0x0017_8801_0A04_0004,
        manufacturer="Signify Netherlands B.V.",
        model="LWA024",
        logical_type=1,
        rx_on_when_idle=True,
        manufacturer_code=0x100B,
        endpoints={
            11: EndpointDescriptor(
                endpoint=11,
                profile_id=0x0104,
                device_id=0x0101,  # Dimmable Light
                in_clusters=[0x0000, 0x0003, 0x0004, 0x0005, 0x0006, 0x0008],
                out_clusters=[0x0019],
            ),
        },
    )

    all_peers = [aqara_dev, ikea_plug, ikea_rodret, philips_bulb]

    async with NcpHostHarness(nv_file) as h:
        for p in all_peers:
            h.rcp.add_peer(p)

        app = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path),
            auto_form=True,
            start_radio=True,
        )
        try:
            # Give the MockSpinelRcpServer the newly formed network key so it can
            # encrypt/decrypt all 802.15.4 NWK frames for the 4 virtual peers!
            h.rcp.set_network_key(bytes(app.state.network_info.network_key.key))

            # Announce all 4 devices via encrypted ZDO Device_annce (0x0013)
            for p in all_peers:
                await h.rcp.inject_device_annce(p)
                await asyncio.sleep(0.1)
            # Parent router (INSPELNING) reports a Route Record for sleepy EndDevice RODRET
            # so ZHA's default SUPPRESS_ROUTE_DISC_NETWORK (0x30) requests have a valid route.
            await h.rcp.inject_nwk_route_record(ikea_rodret, [ikea_plug.short_addr])
            await asyncio.sleep(0.1)

            # Wait for full zigpy ZDO + Basic interview on all 4 devices
            z_aqara = await _wait_device_initialized(app, zigpy_t.EUI64.convert(f"{aqara_dev.ieee:016x}"))
            z_plug = await _wait_device_initialized(app, zigpy_t.EUI64.convert(f"{ikea_plug.ieee:016x}"))
            z_rodret = await _wait_device_initialized(app, zigpy_t.EUI64.convert(f"{ikea_rodret.ieee:016x}"))
            z_philips = await _wait_device_initialized(app, zigpy_t.EUI64.convert(f"{philips_bulb.ieee:016x}"))

            assert z_aqara.manufacturer == "LUMI"
            assert z_aqara.model == "lumi.airrtc.aeu001"
            assert z_plug.manufacturer == "IKEA of Sweden"
            assert z_plug.model == "INSPELNING Smart plug"
            assert z_rodret.manufacturer == "IKEA of Sweden"
            assert z_rodret.model == "RODRET wireless dimmer"
            assert z_philips.manufacturer == "Signify Netherlands B.V."
            assert z_philips.model == "LWA024"

            # Aqara W500: ZCL haElectricalMeasurement (0x0B04) activePower (0x050B) = 234 report
            power_reported = asyncio.Event()
            reported_values: dict[int, Any] = {}

            def on_power_report(event: Any) -> None:
                reported_values[event.attribute_id] = event.value
                if event.attribute_id == 0x050B:
                    power_reported.set()

            em_cluster = z_aqara.endpoints[1].in_clusters[zcl_ha.ElectricalMeasurement.cluster_id]
            em_cluster.on_event("attribute_report", on_power_report)
            await h.rcp.inject_zcl_report(
                dev=aqara_dev,
                src_ep=1,
                cluster_id=0x0B04,
                attr_id=0x050B,
                data_type=0x29,  # int16
                value_bytes=struct.pack("<h", 234),
            )
            await asyncio.wait_for(power_reported.wait(), timeout=4.0)
            assert reported_values[0x050B] == 234
            assert em_cluster.get(0x050B) == 234

            # IKEA RODRET: Sleepy EndDevice sends OnOff Toggle (cmd 0x02) to coordinator
            rodret_toggled = asyncio.Event()

            class RodretListener:
                def cluster_command(self, tsn: int, command_id: int, args: Any) -> None:
                    if command_id == 0x02:
                        rodret_toggled.set()

            rodret_listener = RodretListener()
            rodret_onoff = z_rodret.endpoints[1].out_clusters[zcl_general.OnOff.cluster_id]
            rodret_onoff.add_listener(rodret_listener)
            await h.rcp.inject_zcl_command(
                dev=ikea_rodret,
                src_ep=1,
                cluster_id=0x0006,
                cmd_id=0x02,  # Toggle
            )
            await asyncio.wait_for(rodret_toggled.wait(), timeout=4.0)

            # Philips LWA024: Coordinator sends OnOff.on() on EP 11
            philips_onoff = z_philips.endpoints[11].in_clusters[zcl_general.OnOff.cluster_id]
            await philips_onoff.on()
            assert philips_bulb.on_off_state is True
        finally:
            await app.shutdown()

        # Re-open zigbee.db with a fresh ControllerApplication and verify all 4 devices persisted!
        app_reload = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path),
            auto_form=False,
            start_radio=True,
        )
        try:
            for p in all_peers:
                eui = zigpy_t.EUI64.convert(f"{p.ieee:016x}")
                assert eui in app_reload.devices, f"Device {p.model} ({eui}) missing from zigbee.db!"
                reloaded = app_reload.devices[eui]
                assert reloaded.is_initialized is True
                assert reloaded.manufacturer == p.manufacturer
                assert reloaded.model == p.model
        finally:
            await app_reload.shutdown()


# ---------------------------------------------------------------------------
# T6: permit_join(60) -> permit_join(0), watchdog_feed(), coordinator ZDO, shutdown
# ---------------------------------------------------------------------------


async def test_t6_permit_join_watchdog_coordinator_zdo_and_shutdown(tmp_path: Path) -> None:
    nv_file = tmp_path / "t6_nv.bin"
    db_path = tmp_path / "t6_zigbee.db"

    async with NcpHostHarness(nv_file) as h:
        app = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path),
            auto_form=True,
            start_radio=True,
        )
        try:
            h.rcp.set_network_key(bytes(app.state.network_info.network_key.key))

            # Clear recorded TX frames before permit_join test
            h.rcp.tx_frames.clear()

            # permit_join(60)
            await app.permit(60)
            await asyncio.sleep(0.15)
            pj_60 = [
                f for f in h.rcp.tx_frames
                if (f.get("aps") or {}).get("profile_id") == 0x0000
                and (f.get("aps") or {}).get("cluster_id") == 0x0036
            ]
            # Verify no duplicate broadcast storm (at most 1 Mgmt_Permit_Joining_req TX)
            assert len(pj_60) <= 1, f"Duplicate Mgmt_Permit_Joining_req TX detected: {len(pj_60)}"

            # permit_join(0)
            h.rcp.tx_frames.clear()
            await app.permit(0)
            await asyncio.sleep(0.15)
            pj_0 = [
                f for f in h.rcp.tx_frames
                if (f.get("aps") or {}).get("profile_id") == 0x0000
                and (f.get("aps") or {}).get("cluster_id") == 0x0036
            ]
            assert len(pj_0) <= 1, f"Duplicate permit_join(0) TX detected: {len(pj_0)}"

            # watchdog_feed() succeeds cleanly
            await app.watchdog_feed()

            # ZDO.MgmtLqiReq & ZDO.NodeDescReq to coordinator 0x0000
            lqi_rsp = await app._znp.request_callback_rsp(
                request=c.ZDO.MgmtLqiReq.Req(Dst=0x0000, StartIndex=0),
                callback=c.ZDO.MgmtLqiRsp.Callback(Src=0x0000, partial=True),
            )
            assert lqi_rsp.Status == t.Status.SUCCESS

            nd_rsp = await app._znp.request_callback_rsp(
                request=c.ZDO.NodeDescReq.Req(DstAddr=0x0000, NWKAddrOfInterest=0x0000),
                callback=c.ZDO.NodeDescRsp.Callback(Src=0x0000, partial=True),
            )
            assert nd_rsp.Status == t.Status.SUCCESS
        finally:
            await app.shutdown()


# ---------------------------------------------------------------------------
# T7: Z2M (zigbee-herdsman) Wire-Protocol Regression Tests
# ---------------------------------------------------------------------------


async def test_t7_z2m_zigbee_herdsman_wire_protocol_regression(tmp_path: Path) -> None:
    nv_file = tmp_path / "t7_nv.bin"
    pan_id = 0x3C4D
    ext_pan_id = 0xAABBCCDDEEFF0011
    channel = 15
    nwk_key = bytes.fromhex("102030405060708090a0b0c0d0e0f001")

    peer = VirtualZigbeeDevice(
        short_addr=0x3344,
        ieee=0x0015_8D00_0033_4455,
        manufacturer="LUMI",
        model="lumi.plug.maeu01",
        logical_type=1,
        endpoints={
            1: EndpointDescriptor(
                endpoint=1,
                profile_id=0x0104,
                device_id=0x010A,
                in_clusters=[0x0000, 0x0006],
                out_clusters=[],
            )
        },
    )

    async with NcpHostHarness(nv_file, network_key=nwk_key) as h:
        h.rcp.add_peer(peer)

        z2m = RawZnpClient("127.0.0.1", h.znp_port)
        await z2m.connect()
        try:
            # 1. SYS.Ping & SYS.Version
            ping_rsp = await z2m.sreq(SUBSYS_SYS, 0x01)
            assert len(ping_rsp) == 2
            caps = struct.unpack_from("<H", ping_rsp, 0)[0]
            assert caps & 0x0019  # SYS | AF | ZDO

            ver_rsp = await z2m.sreq(SUBSYS_SYS, 0x02)
            assert len(ver_rsp) >= 5

            # 2. SYS.OSALNVWriteExt / SYS.OSALNVReadExt round-trip
            await z2m.osal_nv_init_and_write(0x0060, bytes([0x55]))
            st, val = await z2m.osal_nv_read_ext(0x0060)
            assert st == 0x00 and val == bytes([0x55])

            # 3. BDBStartCommissioning -> ZDO_STATE_CHANGE_IND(0x09)
            await z2m.z2m_bootstrap_network(
                pan_id=pan_id,
                ext_pan_id=ext_pan_id,
                channel=channel,
                network_key=nwk_key,
            )

            # 4. AF.Register on EP 1 (HA profile 0x0104)
            af_reg_payload = struct.pack("<BHHBBBB", 1, 0x0104, 0x0005, 0, 0, 0, 0)
            af_reg_rsp = await z2m.sreq(SUBSYS_AF, 0x00, af_reg_payload)
            assert af_reg_rsp[0] == 0x00

            # 5. Typed ZDO.ActiveEpReq (0x05) & ZDO.NodeDescReq (0x02) to 0x0000
            aep_srsp = await z2m.sreq(SUBSYS_ZDO, 0x05, struct.pack("<HH", 0x0000, 0x0000))
            assert aep_srsp[0] == 0x00
            aep_ind = await z2m.wait_areq(SUBSYS_ZDO, 0x85, timeout=3.0)
            assert aep_ind[2] == 0x00  # Status == SUCCESS

            nd_srsp = await z2m.sreq(SUBSYS_ZDO, 0x02, struct.pack("<HH", 0x0000, 0x0000))
            assert nd_srsp[0] == 0x00
            nd_ind = await z2m.wait_areq(SUBSYS_ZDO, 0x82, timeout=3.0)
            assert nd_ind[2] == 0x00  # Status == SUCCESS

            # 6. Typed ZDO.BindReq (0x21) to peer 0x3344 -> ZDO.BindRsp (0xA1)
            bind_payload = struct.pack(
                "<HQBHBQB",
                peer.short_addr,
                peer.ieee,
                1,       # src_ep
                0x0006,  # cluster_id
                0x03,    # dst_addr_mode = 64-bit IEEE
                COORDINATOR_IEEE_INT,
                1,       # dst_ep
            )
            bind_srsp = await z2m.sreq(SUBSYS_ZDO, 0x21, bind_payload)
            assert bind_srsp[0] == 0x00
            bind_rsp = await z2m.wait_areq(SUBSYS_ZDO, 0xA1, timeout=3.0)
            assert bind_rsp[2] == 0x00  # Status == SUCCESS

            # 7. AF.DataRequest broadcast (0xFFFF) -> AF.DataConfirm (status == 0x00)
            zcl_data = bytes([0x11, 0x01, 0x02])
            af_req = struct.pack(
                "<HBBHBBBB",
                0xFFFF,  # DstAddr broadcast
                1,       # DstEndpoint
                1,       # SrcEndpoint
                0x0006,  # ClusterId
                0x42,    # TransId
                0x00,    # Options
                30,      # Radius
                len(zcl_data),
            ) + zcl_data
            af_srsp = await z2m.sreq(SUBSYS_AF, 0x01, af_req)
            assert af_srsp[0] == 0x00
            af_cnf = await z2m.wait_areq(SUBSYS_AF, 0x80, timeout=3.0)
            assert af_cnf[0] == 0x00  # Status == SUCCESS
            assert af_cnf[1] == 1     # Endpoint
            assert af_cnf[2] == 0x42  # TransId

            # 8. AF.IncomingMsg (0x81) 3-byte Z-Stack 3.x trailer verification
            # Inject an encrypted ZCL ReportAttributes from peer -> coordinator EP 1
            await h.rcp.inject_zcl_report(
                dev=peer,
                src_ep=1,
                cluster_id=0x0006,
                attr_id=0x0000,
                data_type=0x10,  # bool
                value_bytes=bytes([0x01]),
                dst_ep=1,
            )
            inc = await z2m.wait_areq(SUBSYS_AF, 0x81, timeout=3.0)
            # Wire format: GroupId(2) + ClusterId(2) + SrcAddr(2) + SrcEp(1) + DstEp(1) +
            # WasBroadcast(1) + LQI(1) + SecurityUse(1) + Timestamp(4) + TransSeq(1) + Len(1)
            # = 17 header bytes + Data[Len] + 3-byte trailer (MacSrcAddr(2) + MsgResultRadius(1))
            assert len(inc) >= 17
            data_len = inc[16]
            assert len(inc) == 17 + data_len + 3, (
                f"AF.IncomingMsg must include 3-byte Z-Stack 3.x trailer: "
                f"got {len(inc)} bytes for data_len={data_len}"
            )

            # 9. SYS.SetTxPower
            txp_rsp = await z2m.sreq(SUBSYS_SYS, 0x14, struct.pack("<b", 12))
            assert len(txp_rsp) >= 1
        finally:
            await z2m.close()


# ---------------------------------------------------------------------------
# T8: ZHA (zigpy-znp) Groupcast (AddrMode.Group, dst_ep=None/0) -> PROFILE_HA + AF.DataConfirm
# ---------------------------------------------------------------------------


async def test_t8_zigpy_znp_groupcast_uses_profile_ha_and_emits_data_confirm(tmp_path: Path) -> None:
    nv_file = tmp_path / "t8_nv.bin"
    db_path = tmp_path / "t8_zigbee.db"

    async with NcpHostHarness(nv_file) as h:
        app = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path),
            auto_form=True,
            start_radio=True,
        )
        try:
            h.rcp.set_network_key(bytes(app.state.network_info.network_key.key))
            h.rcp.tx_frames.clear()

            group_id = 0x0002
            zcl_payload = b"\x01\x44\x01"  # ZCL OnOff On
            packet = zigpy_t.ZigbeePacket(
                src=zigpy_t.AddrModeAddress(addr_mode=zigpy_t.AddrMode.NWK, address=0x0000),
                src_ep=1,
                dst=zigpy_t.AddrModeAddress(addr_mode=zigpy_t.AddrMode.Group, address=group_id),
                dst_ep=None,
                tsn=0x44,
                profile_id=0x0104,
                cluster_id=0x0006,
                data=zigpy_t.SerializableBytes(zcl_payload),
            )
            # zigpy-znp sends AF.DataRequestExt(DstAddrMode=Group, DstEndpoint=0) with
            # background=True for AF.DataConfirm. Explicitly capture AF.DataConfirm as
            # well so we verify it arrives without TimeoutError.
            confirm_future = app._znp.wait_for_response(
                c.AF.DataConfirm.Callback(partial=True, TSN=0x44)
            )
            await asyncio.wait_for(app.send_packet(packet), timeout=5.0)
            confirm = await asyncio.wait_for(confirm_future, timeout=5.0)
            assert confirm.Status == t.Status.SUCCESS
            assert confirm.Endpoint == 1
            assert confirm.TSN == 0x44

            deadline = asyncio.get_running_loop().time() + 3.0
            group_frames: list[dict[str, Any]] = []
            while asyncio.get_running_loop().time() < deadline:
                group_frames = [
                    f for f in h.rcp.tx_frames
                    if (f.get("aps") or {}).get("delivery_mode") == 3
                    and (f.get("aps") or {}).get("group_addr") == group_id
                    and (f.get("aps") or {}).get("cluster_id") == 0x0006
                ]
                if group_frames:
                    break
                await asyncio.sleep(0.05)

            assert len(group_frames) >= 1, (
                f"Expected at least 1 OTA groupcast frame, got tx_frames={h.rcp.tx_frames}"
            )
            aps = group_frames[0]["aps"]
            assert aps["profile_id"] == 0x0104, (
                f"Groupcast must use PROFILE_HA (0x0104), got {aps['profile_id']:#06x}"
            )
            assert aps["src_ep"] == 1
            assert aps["payload"] == zcl_payload
        finally:
            await app.shutdown()


# ---------------------------------------------------------------------------
# Helpers for T9–T16
# ---------------------------------------------------------------------------


async def _wait_tx_frame(
    rcp: MockSpinelRcpServer,
    predicate: Any,
    timeout: float = 3.0,
) -> dict[str, Any]:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        for frame in rcp.tx_frames:
            if predicate(frame):
                return frame
        await asyncio.sleep(0.02)
    raise TimeoutError(f"Timed out waiting for matching OTA TX frame (total={len(rcp.tx_frames)})")


async def _osal_nv_read_all(z2m: RawZnpClient, item_id: int, total_len: int) -> bytes:
    out = bytearray()
    while len(out) < total_len:
        st, chunk = await z2m.osal_nv_read_ext(item_id, offset=len(out))
        assert st == 0x00, f"OSAL_NV_READ_EXT({item_id:#x}, off={len(out)}) failed: {st:#x}"
        assert chunk, f"OSAL_NV_READ_EXT({item_id:#x}, off={len(out)}) returned empty chunk"
        out.extend(chunk)
    return bytes(out[:total_len])


# ---------------------------------------------------------------------------
# T9: D1/D2 Dual-Client ZDO & 3-Hop Source Routing
# ---------------------------------------------------------------------------


async def test_t9_d1_d2_dual_client_zdo_and_three_hop_source_routing(tmp_path: Path) -> None:
    nv_file = tmp_path / "t9_nv.bin"
    db_path = tmp_path / "t9_zigbee.db"

    router1 = VirtualZigbeeDevice(
        short_addr=0x3001,
        ieee=0x0015_8D00_0030_0001,
        manufacturer="IKEA of Sweden",
        model="TRADFRI router 1",
        logical_type=1,
        endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000, 0x0006])},
    )
    router2 = VirtualZigbeeDevice(
        short_addr=0x3002,
        ieee=0x0015_8D00_0030_0002,
        manufacturer="IKEA of Sweden",
        model="TRADFRI router 2",
        logical_type=1,
        endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000, 0x0006])},
    )
    target = VirtualZigbeeDevice(
        short_addr=0x3003,
        ieee=0x0015_8D00_0030_0003,
        manufacturer="LUMI",
        model="lumi.switch.target",
        logical_type=1,
        endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000, 0x0006])},
    )

    async with NcpHostHarness(nv_file) as h:
        for dev in (router1, router2, target):
            h.rcp.add_peer(dev)

        # Phase 1: ZHA (zigpy-znp) source routing, 0-hop route record, ExtRouteDisc, malformed relays
        app = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path),
            auto_form=True,
            start_radio=True,
        )
        try:
            nwk_key = bytes(app.state.network_info.network_key.key)
            h.rcp.set_network_key(nwk_key)

            # 1a. AF.DataRequestSrcRtg([R1, R2]) reverses to OTA [R2, R1] with mac_dst=R1
            h.rcp.tx_frames.clear()
            zcl_on = b"\x11\x10\x01"
            cnf_fut = app._znp.wait_for_response(c.AF.DataConfirm.Callback(partial=True, TSN=0x10))
            srsp = await app._znp.request(
                c.AF.DataRequestSrcRtg.Req(
                    DstAddr=target.short_addr,
                    DstEndpoint=1,
                    SrcEndpoint=1,
                    ClusterId=0x0006,
                    TSN=0x10,
                    Options=c.af.TransmitOptions.NONE,
                    Radius=30,
                    SourceRoute=[router1.short_addr, router2.short_addr],
                    Data=zcl_on,
                )
            )
            assert srsp.Status == t.Status.SUCCESS
            cnf = await asyncio.wait_for(cnf_fut, timeout=3.0)
            assert cnf.Status == t.Status.SUCCESS

            src_rtg_frame = await _wait_tx_frame(
                h.rcp,
                lambda f: (f.get("nwk") or {}).get("dst_addr") == target.short_addr
                and (f.get("aps") or {}).get("cluster_id") == 0x0006,
            )
            assert src_rtg_frame["mac"]["dst_addr"] == router1.short_addr
            sr = src_rtg_frame["nwk"]["source_route"]
            assert sr is not None
            assert sr["relay_count"] == 2
            assert sr["relay_index"] == 1
            assert sr["relays"] == [router2.short_addr, router1.short_addr]

            # 1b. AF.DataRequestSrcRtg with SourceRoute=[] bypasses source routing
            h.rcp.tx_frames.clear()
            cnf_fut = app._znp.wait_for_response(c.AF.DataConfirm.Callback(partial=True, TSN=0x11))
            srsp = await app._znp.request(
                c.AF.DataRequestSrcRtg.Req(
                    DstAddr=target.short_addr,
                    DstEndpoint=1,
                    SrcEndpoint=1,
                    ClusterId=0x0006,
                    TSN=0x11,
                    Options=c.af.TransmitOptions.NONE,
                    Radius=30,
                    SourceRoute=[],
                    Data=b"\x11\x11\x00",
                )
            )
            assert srsp.Status == t.Status.SUCCESS
            cnf = await asyncio.wait_for(cnf_fut, timeout=3.0)
            assert cnf.Status == t.Status.SUCCESS

            direct_frame = await _wait_tx_frame(
                h.rcp,
                lambda f: (f.get("nwk") or {}).get("dst_addr") == target.short_addr
                and (f.get("aps") or {}).get("payload") == b"\x11\x11\x00",
            )
            assert direct_frame["nwk"]["source_route"] is None
            assert direct_frame["mac"]["dst_addr"] == target.short_addr

            # 1c. ZDO.ExtRouteDisc options/radius (MTORR with/without cache + unicast RREQ)
            # Wait past BOOT_MTORR_DELAY_US (2.0s) so boot_mtorr cannot coalesce over our test MTORR.
            await asyncio.sleep(2.2)
            h.rcp.tx_frames.clear()
            disc_mto_rc = await app._znp.request(
                c.ZDO.ExtRouteDisc.Req(
                    Dst=0xFFFC,
                    Options=c.zdo.RouteDiscoveryOptions.MTO_WITH_ROUTE_CACHE,
                    Radius=7,
                )
            )
            assert disc_mto_rc.Status == t.Status.SUCCESS
            f_mto_rc = await _wait_tx_frame(
                h.rcp,
                lambda f: (f.get("nwk") or {}).get("frame_type") == 1
                and (f.get("nwk") or {}).get("payload", b"")[:1] == b"\x01"
                and (f.get("nwk") or {}).get("radius") == 7,
                timeout=10.0,
            )
            assert ((f_mto_rc["nwk"]["payload"][1] >> 3) & 0x03) == 1

            h.rcp.tx_frames.clear()
            disc_mto_nrc = await app._znp.request(
                c.ZDO.ExtRouteDisc.Req(
                    Dst=0xFFFC,
                    Options=c.zdo.RouteDiscoveryOptions.MTO_WITHOUT_ROUTE_CACHE,
                    Radius=5,
                )
            )
            assert disc_mto_nrc.Status == t.Status.SUCCESS
            f_mto_nrc = await _wait_tx_frame(
                h.rcp,
                lambda f: (f.get("nwk") or {}).get("frame_type") == 1
                and (f.get("nwk") or {}).get("payload", b"")[:1] == b"\x01"
                and (f.get("nwk") or {}).get("radius") == 5,
                timeout=10.0,
            )
            assert ((f_mto_nrc["nwk"]["payload"][1] >> 3) & 0x03) == 2

            # Known fresh 0-hop direct route for `target` (learned in 1b) short-circuits with
            # ZDO.SrcRtgInd([]) instead of flooding an OTA RREQ; an unrouted target still emits a
            # unicast RREQ (0x01).
            h.rcp.tx_frames.clear()
            cached_rtg_fut = app._znp.wait_for_response(
                c.ZDO.SrcRtgInd.Callback(partial=True, DstAddr=target.short_addr)
            )
            disc_cached = await app._znp.request(
                c.ZDO.ExtRouteDisc.Req(
                    Dst=target.short_addr,
                    Options=c.zdo.RouteDiscoveryOptions.UNICAST,
                    Radius=6,
                )
            )
            assert disc_cached.Status == t.Status.SUCCESS
            cached_rtg = await asyncio.wait_for(cached_rtg_fut, timeout=3.0)
            assert cached_rtg.DstAddr == target.short_addr
            assert list(cached_rtg.Relays) == []

            unknown_dst = 0x3099
            h.rcp.tx_frames.clear()
            disc_uni = await app._znp.request(
                c.ZDO.ExtRouteDisc.Req(
                    Dst=unknown_dst,
                    Options=c.zdo.RouteDiscoveryOptions.UNICAST,
                    Radius=6,
                )
            )
            assert disc_uni.Status == t.Status.SUCCESS
            f_uni = await _wait_tx_frame(
                h.rcp,
                lambda f: (f.get("nwk") or {}).get("frame_type") == 1
                and (f.get("nwk") or {}).get("payload", b"")[:1] == b"\x01"
                and (f.get("nwk") or {}).get("radius") == 6,
                timeout=10.0,
            )
            assert struct.unpack_from("<H", f_uni["nwk"]["payload"], 3)[0] == unknown_dst

            # 1d. 0-hop Route Record -> ZDO.SrcRtgInd([]) + ExtRouteChk == SUCCESS
            src_rtg_ind_fut = app._znp.wait_for_response(
                c.ZDO.SrcRtgInd.Callback(partial=True, DstAddr=router1.short_addr)
            )
            await h.rcp.inject_nwk_route_record(router1, [], mac_src_short=router1.short_addr)
            src_rtg_ind = await asyncio.wait_for(src_rtg_ind_fut, timeout=3.0)
            assert src_rtg_ind.DstAddr == router1.short_addr
            assert list(src_rtg_ind.Relays) == []

            chk_rsp = await app._znp.request(
                c.ZDO.ExtRouteChk.Req(
                    Dst=router1.short_addr,
                    RtStatus=c.zdo.RouteStatus.ACTIVE,
                    Options=c.zdo.RouteOptions.MTO_ROUTE,
                )
            )
            assert chk_rsp.Status == t.Status.SUCCESS

            # 1e. Malformed relay rejection (>12 hops, 0x0000, duplicate hop)
            srsp_over = await app._znp.request(
                c.AF.DataRequestSrcRtg.Req(
                    DstAddr=target.short_addr,
                    DstEndpoint=1,
                    SrcEndpoint=1,
                    ClusterId=0x0006,
                    TSN=0x12,
                    Options=c.af.TransmitOptions.NONE,
                    Radius=30,
                    SourceRoute=[0x1001 + i for i in range(13)],
                    Data=b"\x11\x12\x01",
                )
            )
            assert srsp_over.Status == t.Status.INVALID_PARAMETER

            for bad_tsn, bad_relays in (
                (0x13, [0x0000]),
                (0x14, [router1.short_addr, router1.short_addr]),
                (0x15, [target.short_addr]),
            ):
                cnf_fut = app._znp.wait_for_response(
                    c.AF.DataConfirm.Callback(partial=True, TSN=bad_tsn)
                )
                srsp_bad = await app._znp.request(
                    c.AF.DataRequestSrcRtg.Req(
                        DstAddr=target.short_addr,
                        DstEndpoint=1,
                        SrcEndpoint=1,
                        ClusterId=0x0006,
                        TSN=bad_tsn,
                        Options=c.af.TransmitOptions.NONE,
                        Radius=30,
                        SourceRoute=bad_relays,
                        Data=bytes([0x11, bad_tsn, 0x01]),
                    )
                )
                if srsp_bad.Status == t.Status.SUCCESS:
                    bad_cnf = await asyncio.wait_for(cnf_fut, timeout=3.0)
                    assert bad_cnf.Status == t.Status.INVALID_PARAMETER
                else:
                    cnf_fut.cancel()
                    assert srsp_bad.Status == t.Status.INVALID_PARAMETER
        finally:
            await app.shutdown()

        # Phase 2: Z2M (RawZnpClient) cached source routing + typed ZDO UnbindReq/MgmtLeaveReq
        z2m = RawZnpClient("127.0.0.1", h.znp_port)
        await z2m.connect()
        try:
            # Start restored network after app.shutdown() soft-reset
            assert (await z2m.sreq(SUBSYS_APP_CNF, 0x05, bytes([0x04])))[0] == 0x00
            while True:
                st_ind = await z2m.wait_areq(SUBSYS_ZDO, 0xC0, timeout=4.0)
                if st_ind and st_ind[0] == 0x09:
                    break
            # Register EP 1 (HA)
            reg_rsp = await z2m.sreq(SUBSYS_AF, 0x00, struct.pack("<BHHBBBB", 1, 0x0104, 0x0005, 0, 0, 0, 0))
            assert reg_rsp[0] in (0x00, 0xB8)

            # Inject 2-hop Route Record for target -> coordinator caches [R2, R1]
            await h.rcp.inject_nwk_route_record(
                target,
                [router2.short_addr, router1.short_addr],
                mac_src_short=router1.short_addr,
            )
            ind = await z2m.wait_areq(SUBSYS_ZDO, 0xC4, timeout=3.0)
            ind_dst, ind_cnt = struct.unpack_from("<HB", ind, 0)
            assert ind_dst == target.short_addr
            assert ind_cnt == 2
            assert list(struct.unpack_from("<HH", ind, 3)) == [router2.short_addr, router1.short_addr]

            # Z2M plain AF.DataRequest uses cached source route [R2, R1] with mac_dst=R1
            h.rcp.tx_frames.clear()
            zcl_z2m = b"\x11\x22\x01"
            af_req = struct.pack(
                "<HBBHBBBB",
                target.short_addr,
                1,
                1,
                0x0006,
                0x22,
                0x00,
                30,
                len(zcl_z2m),
            ) + zcl_z2m
            assert (await z2m.sreq(SUBSYS_AF, 0x01, af_req))[0] == 0x00
            af_cnf = await z2m.wait_areq(SUBSYS_AF, 0x80, timeout=3.0)
            assert af_cnf[0] == 0x00 and af_cnf[2] == 0x22

            cached_frame = await _wait_tx_frame(
                h.rcp,
                lambda f: (f.get("nwk") or {}).get("dst_addr") == target.short_addr
                and (f.get("aps") or {}).get("payload") == zcl_z2m,
            )
            assert cached_frame["mac"]["dst_addr"] == router1.short_addr
            assert cached_frame["nwk"]["source_route"] is not None
            assert cached_frame["nwk"]["source_route"]["relays"] == [router2.short_addr, router1.short_addr]

            # Typed ZDO.UnbindReq (0x22) -> ZDO.UnbindRsp (0xA2)
            unbind_payload = struct.pack(
                "<HQBHBQB",
                router1.short_addr,
                router1.ieee,
                1,
                0x0006,
                0x03,
                COORDINATOR_IEEE_INT,
                1,
            )
            assert (await z2m.sreq(SUBSYS_ZDO, 0x22, unbind_payload))[0] == 0x00
            unbind_rsp = await z2m.wait_areq(SUBSYS_ZDO, 0xA2, timeout=3.0)
            assert unbind_rsp[2] == 0x00

            # Typed ZDO.MgmtLeaveReq (0x34) -> ZDO.MgmtLeaveRsp (0xB4)
            leave_payload = struct.pack("<HQB", router1.short_addr, router1.ieee, 0x00)
            assert (await z2m.sreq(SUBSYS_ZDO, 0x34, leave_payload))[0] == 0x00
            leave_rsp = await z2m.wait_areq(SUBSYS_ZDO, 0xB4, timeout=3.0)
            assert leave_rsp[2] == 0x00
        finally:
            await z2m.close()


# ---------------------------------------------------------------------------
# T10: D3 Dual-Client Inbound Groupcast & Broadcast Fanout + Outbound Broadcast
# ---------------------------------------------------------------------------


async def test_t10_d3_dual_client_inbound_groupcast_and_outbound_broadcast(tmp_path: Path) -> None:
    nv_file = tmp_path / "t10_nv.bin"
    db_path = tmp_path / "t10_zigbee.db"

    sender = VirtualZigbeeDevice(
        short_addr=0x4001,
        ieee=0x0015_8D00_0040_0001,
        manufacturer="IKEA of Sweden",
        model="TRADFRI remote",
        logical_type=1,
        endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000, 0x0006])},
    )

    async with NcpHostHarness(nv_file) as h:
        h.rcp.add_peer(sender)

        # Phase 1: ZHA inbound groupcast (AddrMode.Group, WasBroadcast == 0) + outbound broadcast
        app = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path),
            auto_form=True,
            start_radio=True,
        )
        try:
            h.rcp.set_network_key(bytes(app.state.network_info.network_key.key))

            received_packets: list[zigpy_t.ZigbeePacket] = []
            orig_packet_received = app.packet_received

            def spy_packet_received(packet: zigpy_t.ZigbeePacket) -> None:
                received_packets.append(packet)
                orig_packet_received(packet)

            app.packet_received = spy_packet_received  # type: ignore[method-assign]

            inc_fut = app._znp.wait_for_response(
                c.AF.IncomingMsg.Callback(partial=True, GroupId=0x1234, ClusterId=0x0006)
            )
            await h.rcp.inject_aps_groupcast(
                dev=sender,
                group_id=0x1234,
                src_ep=1,
                cluster_id=0x0006,
                zcl_payload=b"\x01\x55\x02",
            )
            inc_msg = await asyncio.wait_for(inc_fut, timeout=3.0)
            assert inc_msg.GroupId == 0x1234
            assert inc_msg.WasBroadcast == 0

            deadline = asyncio.get_running_loop().time() + 2.0
            while asyncio.get_running_loop().time() < deadline:
                if any(
                    p.dst.addr_mode == zigpy_t.AddrMode.Group and p.dst.address == 0x1234
                    for p in received_packets
                ):
                    break
                await asyncio.sleep(0.02)
            assert any(
                p.dst.addr_mode == zigpy_t.AddrMode.Group and p.dst.address == 0x1234
                for p in received_packets
            ), f"ZHA did not receive AddrMode.Group(0x1234): {received_packets}"

            # Outbound broadcast 0xFFFD and 0xFFFC succeed
            for tsn, bcast_addr in ((0x61, 0xFFFD), (0x62, 0xFFFC)):
                h.rcp.tx_frames.clear()
                cnf_fut = app._znp.wait_for_response(c.AF.DataConfirm.Callback(partial=True, TSN=tsn))
                srsp = await app._znp.request(
                    c.AF.DataRequestExt.Req(
                        DstAddrModeAddress=t.AddrModeAddress(
                            mode=t.AddrMode.Broadcast,
                            address=t.NWK(bcast_addr),
                        ),
                        DstEndpoint=0xFF,
                        DstPanId=0x0000,
                        SrcEndpoint=1,
                        ClusterId=0x0006,
                        TSN=tsn,
                        Options=c.af.TransmitOptions.NONE,
                        Radius=30,
                        Data=bytes([0x11, tsn, 0x01]),
                    )
                )
                assert srsp.Status == t.Status.SUCCESS
                cnf = await asyncio.wait_for(cnf_fut, timeout=10.0)
                assert cnf.Status == t.Status.SUCCESS
                await _wait_tx_frame(
                    h.rcp,
                    lambda f, a=bcast_addr: (f.get("nwk") or {}).get("dst_addr") == a,
                    timeout=10.0,
                )

            # Outbound invalid broadcast targets 0xFFFE and 0xFFF8 return INVALID_PARAMETER
            for bad_addr in (0xFFFE, 0xFFF8):
                srsp_bad = await app._znp.request(
                    c.AF.DataRequestExt.Req(
                        DstAddrModeAddress=t.AddrModeAddress(
                            mode=t.AddrMode.Broadcast,
                            address=t.NWK(bad_addr),
                        ),
                        DstEndpoint=0xFF,
                        DstPanId=0x0000,
                        SrcEndpoint=1,
                        ClusterId=0x0006,
                        TSN=0x63,
                        Options=c.af.TransmitOptions.NONE,
                        Radius=30,
                        Data=b"\x11\x63\x01",
                    )
                )
                assert srsp_bad.Status == t.Status.INVALID_PARAMETER
        finally:
            await app.shutdown()

        # Phase 2: Z2M inbound groupcast, dst_ep=0xFF profile fanout, outbound broadcast guards
        z2m = RawZnpClient("127.0.0.1", h.znp_port)
        await z2m.connect()
        try:
            # Start restored network after app.shutdown() soft-reset
            assert (await z2m.sreq(SUBSYS_APP_CNF, 0x05, bytes([0x04])))[0] == 0x00
            while True:
                st_ind = await z2m.wait_areq(SUBSYS_ZDO, 0xC0, timeout=4.0)
                if st_ind and st_ind[0] == 0x09:
                    break
            # Register two HA endpoints (EP 1, EP 2) and one non-HA ZLL endpoint (EP 10)
            for ep, prof in ((1, 0x0104), (2, 0x0104), (10, 0xC05E)):
                rsp = await z2m.sreq(SUBSYS_AF, 0x00, struct.pack("<BHHBBBB", ep, prof, 0x0005, 0, 0, 0, 0))
                assert rsp[0] in (0x00, 0xB8)

            # Inbound APS Groupcast -> group_id=0x1234, was_broadcast=0
            await h.rcp.inject_aps_groupcast(
                dev=sender,
                group_id=0x1234,
                src_ep=1,
                cluster_id=0x0006,
                zcl_payload=b"\x01\x56\x02",
            )
            inc = await z2m.wait_areq(SUBSYS_AF, 0x81, timeout=3.0)
            gid, cid, src_addr, src_ep, dst_ep, was_bcast = struct.unpack_from("<HHHBBB", inc, 0)
            assert gid == 0x1234
            assert cid == 0x0006
            assert src_addr == sender.short_addr
            assert was_bcast == 0

            # Inbound APS Broadcast (dst_ep=0xFF, profile=0x0104) fans out to EP 1 & EP 2 only
            await h.rcp.inject_aps_broadcast(
                dev=sender,
                dst_short=0xFFFD,
                dst_ep=0xFF,
                src_ep=1,
                cluster_id=0x0006,
                zcl_payload=b"\x01\x57\x00",
                profile_id=0x0104,
            )
            seen_eps: set[int] = set()
            for _ in range(2):
                b_inc = await z2m.wait_areq(SUBSYS_AF, 0x81, timeout=3.0)
                _, _, _, _, b_dst_ep, b_was_bcast = struct.unpack_from("<HHHBBB", b_inc, 0)
                assert b_was_bcast == 1
                seen_eps.add(b_dst_ep)
            assert seen_eps == {1, 2}, f"Expected fanout to HA EPs {{1, 2}}, got {seen_eps}"
            # Ensure EP 10 (profile 0xC05E) did NOT receive a copy
            with pytest.raises(TimeoutError):
                await z2m.wait_areq(SUBSYS_AF, 0x81, timeout=0.25)

            # Outbound broadcast 0xFFFD & 0xFFFC succeed; 0xFFFE & 0xFFF8 return 0x02
            for tsn, bcast_addr in ((0x71, 0xFFFD), (0x72, 0xFFFC)):
                req = struct.pack("<HBBHBBBB", bcast_addr, 0xFF, 1, 0x0006, tsn, 0x00, 30, 3) + b"\x11\x71\x01"
                assert (await z2m.sreq(SUBSYS_AF, 0x01, req))[0] == 0x00
                cnf = await z2m.wait_areq(SUBSYS_AF, 0x80, timeout=10.0)
                assert cnf[0] == 0x00 and cnf[2] == tsn

            for bad_addr in (0xFFFE, 0xFFF8):
                req = struct.pack("<HBBHBBBB", bad_addr, 0xFF, 1, 0x0006, 0x73, 0x00, 30, 3) + b"\x11\x73\x01"
                assert (await z2m.sreq(SUBSYS_AF, 0x01, req))[0] == 0x02
        finally:
            await z2m.close()


# ---------------------------------------------------------------------------
# T11: D4 Dual-Client Transmit Options & Security Guards
# ---------------------------------------------------------------------------


async def test_t11_d4_dual_client_transmit_options_and_security_guards(tmp_path: Path) -> None:
    nv_file = tmp_path / "t11_nv.bin"
    db_path = tmp_path / "t11_zigbee.db"

    relay = VirtualZigbeeDevice(
        short_addr=0x5001,
        ieee=0x0015_8D00_0050_0001,
        manufacturer="IKEA of Sweden",
        model="TRADFRI relay",
        logical_type=1,
        endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000, 0x0006])},
    )
    target = VirtualZigbeeDevice(
        short_addr=0x5002,
        ieee=0x0015_8D00_0050_0002,
        manufacturer="LUMI",
        model="lumi.plug.d4",
        logical_type=1,
        endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000, 0x0006])},
    )

    async with NcpHostHarness(nv_file) as h:
        h.rcp.add_peer(relay)
        h.rcp.add_peer(target)

        # Phase 1: ZHA ACK_REQUEST (0x30, radius=0) & AF_OPT_EN_SECURITY (0x40) fail-closed
        app = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path),
            auto_form=True,
            start_radio=True,
        )
        try:
            h.rcp.set_network_key(bytes(app.state.network_info.network_key.key))

            # ZH-9: SUPPRESS_ROUTE_DISC_NETWORK (0x20) to an unrouted target fast-fails with NWK_NO_ROUTE (0xCD).
            cnf_noroute_fut = app._znp.wait_for_response(
                c.AF.DataConfirm.Callback(partial=True, TSN=0x30)
            )
            srsp_nr = await app._znp.request(
                c.AF.DataRequestExt.Req(
                    DstAddrModeAddress=t.AddrModeAddress(
                        mode=t.AddrMode.NWK,
                        address=t.NWK(target.short_addr),
                    ),
                    DstEndpoint=1,
                    DstPanId=0x0000,
                    SrcEndpoint=1,
                    ClusterId=0x0006,
                    TSN=0x30,
                    Options=(
                        c.af.TransmitOptions.ACK_REQUEST
                        | c.af.TransmitOptions.SUPPRESS_ROUTE_DISC_NETWORK
                    ),
                    Radius=0,
                    Data=b"\x11\x30\x01",
                )
            )
            assert srsp_nr.Status == t.Status.SUCCESS
            cnf_nr = await asyncio.wait_for(cnf_noroute_fut, timeout=3.0)
            assert cnf_nr.Status == t.Status.NWK_NO_ROUTE

            # Seed 0-hop source route for target via Route Record (without triggering
            # a Device_annce background interview) so 0x30 transmits cleanly.
            await h.rcp.inject_nwk_route_record(target, [])
            await asyncio.sleep(0.1)

            h.rcp.tx_frames.clear()
            cnf_fut = app._znp.wait_for_response(c.AF.DataConfirm.Callback(partial=True, TSN=0x31))
            srsp = await app._znp.request(
                c.AF.DataRequestExt.Req(
                    DstAddrModeAddress=t.AddrModeAddress(
                        mode=t.AddrMode.NWK,
                        address=t.NWK(target.short_addr),
                    ),
                    DstEndpoint=1,
                    DstPanId=0x0000,
                    SrcEndpoint=1,
                    ClusterId=0x0006,
                    TSN=0x31,
                    Options=(
                        c.af.TransmitOptions.ACK_REQUEST
                        | c.af.TransmitOptions.SUPPRESS_ROUTE_DISC_NETWORK
                    ),
                    Radius=0,
                    Data=b"\x11\x31\x01",
                )
            )
            assert srsp.Status == t.Status.SUCCESS
            cnf = await asyncio.wait_for(cnf_fut, timeout=3.0)
            assert cnf.Status == t.Status.SUCCESS

            ack_frame = await _wait_tx_frame(
                h.rcp,
                lambda f: (f.get("aps") or {}).get("payload") == b"\x11\x31\x01",
            )
            assert ack_frame["aps"]["ack_req"] is True
            assert ack_frame["nwk"]["radius"] == 30

            # ZHA AF_OPT_EN_SECURITY (0x40) fails closed with 0xB1 / 0xAD and emits no OTA frame to target
            h.rcp.tx_frames.clear()
            sec_srsp = await app._znp.request(
                c.AF.DataRequestExt.Req(
                    DstAddrModeAddress=t.AddrModeAddress(
                        mode=t.AddrMode.NWK,
                        address=t.NWK(target.short_addr),
                    ),
                    DstEndpoint=1,
                    DstPanId=0x0000,
                    SrcEndpoint=1,
                    ClusterId=0x0006,
                    TSN=0x32,
                    Options=c.af.TransmitOptions.ENABLE_SECURITY,
                    Radius=30,
                    Data=b"\x11\x32\x01",
                )
            )
            assert int(sec_srsp.Status) in (0xB1, 0xAD)
            await asyncio.sleep(0.1)
            assert not any(
                (f.get("nwk") or {}).get("dst_addr") == target.short_addr
                for f in h.rcp.tx_frames
            )
        finally:
            await app.shutdown()

        # Phase 2: Z2M non-ACK (0x00, radius=30, 0xE9 on NO_ACK), 0x40 guard, SKIP_ROUTING (0x80)
        z2m = RawZnpClient("127.0.0.1", h.znp_port)
        await z2m.connect()
        try:
            # Start restored network after app.shutdown() soft-reset
            assert (await z2m.sreq(SUBSYS_APP_CNF, 0x05, bytes([0x04])))[0] == 0x00
            while True:
                st_ind = await z2m.wait_areq(SUBSYS_ZDO, 0xC0, timeout=4.0)
                if st_ind and st_ind[0] == 0x09:
                    break
            reg = await z2m.sreq(SUBSYS_AF, 0x00, struct.pack("<BHHBBBB", 1, 0x0104, 0x0005, 0, 0, 0, 0))
            assert reg[0] in (0x00, 0xB8)

            # Non-ACK success
            h.rcp.tx_frames.clear()
            req_ok = struct.pack("<HBBHBBBB", target.short_addr, 1, 1, 0x0006, 0x41, 0x00, 30, 3) + b"\x11\x41\x01"
            assert (await z2m.sreq(SUBSYS_AF, 0x01, req_ok))[0] == 0x00
            cnf_ok = await z2m.wait_areq(SUBSYS_AF, 0x80, timeout=3.0)
            assert cnf_ok[0] == 0x00 and cnf_ok[2] == 0x41
            non_ack_frame = await _wait_tx_frame(
                h.rcp,
                lambda f: (f.get("aps") or {}).get("payload") == b"\x11\x41\x01",
            )
            assert non_ack_frame["aps"]["ack_req"] is False
            assert non_ack_frame["nwk"]["radius"] == 30

            # Non-ACK with SPINEL_STATUS_NO_ACK (17) -> AF.DataConfirm 0xE9 (MAC_NO_ACK)
            h.rcp.tx_status_overrides.append(SPINEL_STATUS_NO_ACK)
            req_noack = struct.pack("<HBBHBBBB", target.short_addr, 1, 1, 0x0006, 0x42, 0x00, 30, 3) + b"\x11\x42\x01"
            assert (await z2m.sreq(SUBSYS_AF, 0x01, req_noack))[0] == 0x00
            cnf_noack = await z2m.wait_areq(SUBSYS_AF, 0x80, timeout=3.0)
            assert cnf_noack[0] == 0xE9 and cnf_noack[2] == 0x42

            # Z2M AF_OPT_EN_SECURITY (0x40) fails closed with 0xB1 / 0xAD and zero OTA TX to target
            h.rcp.tx_frames.clear()
            req_sec = struct.pack("<HBBHBBBB", target.short_addr, 1, 1, 0x0006, 0x43, 0x40, 30, 3) + b"\x11\x43\x01"
            sec_rsp = await z2m.sreq(SUBSYS_AF, 0x01, req_sec)
            assert sec_rsp[0] in (0xB1, 0xAD)
            await asyncio.sleep(0.1)
            assert not any(
                (f.get("nwk") or {}).get("dst_addr") == target.short_addr
                for f in h.rcp.tx_frames
            )

            # Seed cached source route [relay] for target, then bypass with SKIP_ROUTING (0x80)
            await h.rcp.inject_nwk_route_record(target, [relay.short_addr], mac_src_short=relay.short_addr)
            await z2m.wait_areq(SUBSYS_ZDO, 0xC4, timeout=3.0)

            h.rcp.tx_frames.clear()
            req_skip = struct.pack("<HBBHBBBB", target.short_addr, 1, 1, 0x0006, 0x44, 0x80, 30, 3) + b"\x11\x44\x01"
            assert (await z2m.sreq(SUBSYS_AF, 0x01, req_skip))[0] == 0x00
            cnf_skip = await z2m.wait_areq(SUBSYS_AF, 0x80, timeout=3.0)
            assert cnf_skip[0] == 0x00 and cnf_skip[2] == 0x44
            skip_frame = await _wait_tx_frame(
                h.rcp,
                lambda f: (f.get("aps") or {}).get("payload") == b"\x11\x44\x01",
            )
            assert skip_frame["nwk"]["source_route"] is None
            assert skip_frame["mac"]["dst_addr"] == target.short_addr
        finally:
            await z2m.close()


# ---------------------------------------------------------------------------
# T12: D5 Sleepy Child 0xF0 Recovery & SRSP Validation
# ---------------------------------------------------------------------------


async def test_t12_d5_sleepy_child_0xf0_recovery_and_srsp_validation(tmp_path: Path) -> None:
    nv_file = tmp_path / "t12_nv.bin"
    nwk_key = bytes.fromhex("2122232425262728292a2b2c2d2e2f30")

    sleepy = VirtualZigbeeDevice(
        short_addr=0x6001,
        ieee=0x0015_8D00_0060_0001,
        manufacturer="IKEA of Sweden",
        model="RODRET direct child",
        logical_type=2,
        rx_on_when_idle=False,
        parent_short=None,
        auto_poll=False,
        endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000, 0x0006])},
    )

    async with NcpHostHarness(nv_file, network_key=nwk_key) as h:
        h.rcp.add_peer(sleepy)

        z2m = RawZnpClient("127.0.0.1", h.znp_port)
        await z2m.connect()
        try:
            await z2m.z2m_bootstrap_network(
                pan_id=0x6162,
                ext_pan_id=0x6655443322110099,
                channel=15,
                network_key=nwk_key,
            )
            assert (await z2m.sreq(SUBSYS_AF, 0x00, struct.pack("<BHHBBBB", 1, 0x0104, 0x0005, 0, 0, 0, 0)))[0] == 0x00

            # 1. UTIL.AssocAdd (shortAddr(2) + extAddr(8) + nodeRelation(1)=0x01 sleepy child)
            add_rsp = await z2m.sreq(
                SUBSYS_UTIL,
                0x4C,
                struct.pack("<HQB", sleepy.short_addr, sleepy.ieee, 0x01),
            )
            assert add_rsp[0] == 0x00

            # UTIL.AssocGetWithAddress returns 29B struct with matching short_addr & node_relation
            get_rsp = await z2m.sreq(
                SUBSYS_UTIL,
                0x4A,
                struct.pack("<QH", sleepy.ieee, 0x0000),
            )
            assert len(get_rsp) == 29
            found_short, _addr_idx, found_rel = struct.unpack_from("<HHB", get_rsp, 0)
            assert found_short == sleepy.short_addr
            assert found_rel == 0x01

            # 2. Direct sleepy child non-ACK send WITH explicit poll -> AF.DataConfirm(0x00)
            req_poll = struct.pack("<HBBHBBBB", sleepy.short_addr, 1, 1, 0x0006, 0x51, 0x00, 30, 3) + b"\x11\x51\x01"
            assert (await z2m.sreq(SUBSYS_AF, 0x01, req_poll))[0] == 0x00
            await asyncio.sleep(0.1)
            await h.rcp.send_sleepy_poll(sleepy)
            cnf_ok = await z2m.wait_areq(SUBSYS_AF, 0x80, timeout=3.0)
            assert cnf_ok[0] == 0x00 and cnf_ok[2] == 0x51

            # 3. Direct sleepy child non-ACK send WITHOUT poll -> expires after 7.68s with 0xF0
            req_exp = struct.pack("<HBBHBBBB", sleepy.short_addr, 1, 1, 0x0006, 0x52, 0x00, 30, 3) + b"\x11\x52\x00"
            assert (await z2m.sreq(SUBSYS_AF, 0x01, req_exp))[0] == 0x00
            cnf_exp = await z2m.wait_areq(SUBSYS_AF, 0x80, timeout=10.5)
            assert cnf_exp[0] == 0xF0 and cnf_exp[2] == 0x52

            # 4. UTIL.AssocRemove -> subsequent AssocGetWithAddress returns not-found (0xFFFF)
            rem_rsp = await z2m.sreq(SUBSYS_UTIL, 0x4B, struct.pack("<Q", sleepy.ieee))
            assert rem_rsp[0] == 0x00
            get_after = await z2m.sreq(SUBSYS_UTIL, 0x4A, struct.pack("<QH", sleepy.ieee, 0x0000))
            assert struct.unpack_from("<H", get_after, 0)[0] == 0xFFFF

            # 5. AF.DataRequestExt(mode=0x00) -> SRSP UnsupportedMode (0x12 / 18 decimal)
            # Payload: mode(1)+addr(8)+dstEp(1)+pan(2)+srcEp(1)+cluster(2)+tsn(1)+opt(1)+rad(1)+len(2)+data
            bad_ext = struct.pack(
                "<BQBHBHBBBH",
                0x00,
                0,
                1,
                0x0000,
                1,
                0x0006,
                0x53,
                0x00,
                30,
                3,
            ) + b"\x11\x53\x01"
            ext_srsp = await z2m.sreq(SUBSYS_AF, 0x02, bad_ext)
            assert ext_srsp[0] == int(t.Status.UNSUPPORTED_MODE)
        finally:
            await z2m.close()


# ---------------------------------------------------------------------------
# T13: D6 Unaligned Structs, 500B Chunked NV & Factory Reset FC Clearing
# ---------------------------------------------------------------------------


async def test_t13_d6_unaligned_structs_500b_chunked_nv_and_factory_reset_fc(tmp_path: Path) -> None:
    nv_file = tmp_path / "t13_nv.bin"
    db_path = tmp_path / "t13_zigbee.db"

    blob_16 = bytes((i * 7 + 3) & 0xFF for i in range(500))
    blob_8 = bytes((i * 13 + 5) & 0xFF for i in range(500))

    async with NcpHostHarness(nv_file) as h:
        # 1. Restore a high-FC backup via ZHA so NV_NIB/NV_NWKKEY/NV_ITEM_HOST_FC are populated
        backup_dict = {
            "metadata": {
                "format": "zigpy/open-coordinator-backup",
                "version": 1,
                "source": "zigpy-znp-test",
                "internal": {"date": "2026-12-13T10:00:00.000Z"},
            },
            "stack_specific": {"zstack": {}},
            "coordinator_ieee": COORDINATOR_IEEE_HEX,
            "pan_id": "7172",
            "extended_pan_id": "7766554433221100",
            "nwk_update_id": 1,
            "security_level": 5,
            "channel": 15,
            "channel_mask": [15],
            "network_key": {
                "key": "3132333435363738393a3b3c3d3e3f40",
                "sequence_number": 0,
                "frame_counter": 25000,
            },
            "devices": [],
        }
        app1 = ControllerApplication(make_zigpy_config(h.znp_port, db_path))
        await app1.startup(auto_form=True)
        try:
            await app1.backups.restore_backup(
                zigpy.backups.NetworkBackup.from_open_coordinator_json(backup_dict)
            )
            await app1.load_network_info(load_devices=False)
            assert app1.state.network_info.network_key.tx_counter >= 25000
        finally:
            await app1.shutdown()

        # 2. Check unaligned struct sizes (28B/29B/21B/110B/322B) & write 500B chunked NV items
        z2m = RawZnpClient("127.0.0.1", h.znp_port)
        await z2m.connect()
        try:
            find_rsp = await z2m.sreq(SUBSYS_UTIL, 0x49, bytes([0]))
            assert len(find_rsp) == 28, f"Expected 28B UTIL_ASSOC_FIND_DEVICE, got {len(find_rsp)}"

            get_rsp = await z2m.sreq(SUBSYS_UTIL, 0x4A, struct.pack("<QH", 0, 0))
            assert len(get_rsp) == 29, f"Expected 29B UTIL_ASSOC_GET_WITH_ADDRESS, got {len(get_rsp)}"

            for item_id, expected_len in ((0x0082, 21), (0x0021, 110), (0x004C, 322)):
                len_rsp = await z2m.sreq(SUBSYS_SYS, 0x13, struct.pack("<H", item_id))
                actual_len = struct.unpack_from("<H", len_rsp, 0)[0]
                assert actual_len == expected_len, (
                    f"NV item {item_id:#06x}: expected {expected_len}B, got {actual_len}B"
                )

            # Initialize 500B items 0x0401 (16-bit write) & 0x0402 (8-bit write)
            for item_id in (0x0401, 0x0402):
                init_rsp = await z2m.sreq(SUBSYS_SYS, 0x07, struct.pack("<HHB", item_id, 500, 0))
                assert init_rsp[0] in (0x00, 0x09)

            # Write 500B in 100B chunks using 16-bit length OSALNVWriteExt (Id:u16, Off:u16, Len:u16, Val)
            for off in range(0, 500, 100):
                chunk = blob_16[off : off + 100]
                wr = await z2m.sreq(
                    SUBSYS_SYS,
                    0x1D,
                    struct.pack("<HHH", 0x0401, off, len(chunk)) + chunk,
                )
                assert wr[0] == 0x00

            # Write 500B in 100B chunks using 8-bit length OSALNVWriteExt (Id:u16, Off:u16, Len:u8, Val)
            for off in range(0, 500, 100):
                chunk = blob_8[off : off + 100]
                wr = await z2m.sreq(
                    SUBSYS_SYS,
                    0x1D,
                    struct.pack("<HHB", 0x0402, off, len(chunk)) + chunk,
                )
                assert wr[0] == 0x00
        finally:
            await z2m.close()

        # 3. Restart zigbee-ncp-host and verify both 500B blobs persisted byte-for-byte
        await h.restart()

        z2m2 = RawZnpClient("127.0.0.1", h.znp_port)
        await z2m2.connect()
        try:
            assert await _osal_nv_read_all(z2m2, 0x0401, 500) == blob_16
            assert await _osal_nv_read_all(z2m2, 0x0402, 500) == blob_8

            # 4. Factory reset (ClearConfig | ClearState = 0x03) + SYS.ResetReq(Soft) clears NV_ITEM_HOST_FC
            await z2m2.osal_nv_init_and_write(0x0003, bytes([0x03]))
            await z2m2.areq(SUBSYS_SYS, 0x00, bytes([0x01]))
            await z2m2.wait_areq(SUBSYS_SYS, 0x80, timeout=3.0)
        finally:
            await z2m2.close()

        # Form a brand-new network and verify high FC (25000) did NOT leak into fresh network
        app2 = ControllerApplication(make_zigpy_config(h.znp_port, tmp_path / "t13_fresh.db"))
        await app2.startup(auto_form=True)
        try:
            await app2.load_network_info(load_devices=False)
            assert app2.state.network_info.network_key.tx_counter < 25000, (
                f"NV_ITEM_HOST_FC leaked across ClearState|ClearConfig: "
                f"tx_counter={app2.state.network_info.network_key.tx_counter}"
            )
        finally:
            await app2.shutdown()


# ---------------------------------------------------------------------------
# T14: D7 Multi-Channel Backup, Pre-Start Load, Rotated Key & Install Codes
# ---------------------------------------------------------------------------


async def test_t14_d7_multichannel_backup_pre_start_rotated_key_and_install_codes(
    tmp_path: Path,
) -> None:
    # Part A: Multi-channel [11, 15, 20, 25] on Ch 20 + is_child=True + pre-start & post-start fidelity
    nv_file_a = tmp_path / "t14a_nv.bin"
    child_ieee = "00158d0001140001"
    router_ieee = "00158d0001140002"
    nwk_key_hex = "4142434445464748494a4b4c4d4e4f50"
    backup_dict = {
        "metadata": {
            "format": "zigpy/open-coordinator-backup",
            "version": 1,
            "source": "zigpy-znp-test",
            "internal": {"date": "2026-12-13T10:00:00.000Z"},
        },
        "stack_specific": {"zstack": {}},
        "coordinator_ieee": COORDINATOR_IEEE_HEX,
        "pan_id": "1415",
        "extended_pan_id": "1414141414141414",
        "nwk_update_id": 3,
        "security_level": 5,
        "channel": 20,
        "channel_mask": [11, 15, 20, 25],
        "network_key": {
            "key": nwk_key_hex,
            "sequence_number": 0,
            "frame_counter": 1200,
        },
        "devices": [
            {
                "nwk_address": "2211",
                "ieee_address": child_ieee,
                "is_child": True,
                "link_key": {
                    "key": "aa11bb22cc33dd44ee55ff6600771188",
                    "tx_counter": 10,
                    "rx_counter": 20,
                },
            },
            {
                "nwk_address": "2212",
                "ieee_address": router_ieee,
                "is_child": False,
                "link_key": {
                    "key": "11aa22bb33cc44dd55ee66ff77008811",
                    "tx_counter": 30,
                    "rx_counter": 40,
                },
            },
        ],
    }
    backup = zigpy.backups.NetworkBackup.from_open_coordinator_json(backup_dict)

    async with NcpHostHarness(nv_file_a) as h:
        app1 = ControllerApplication(make_zigpy_config(h.znp_port, tmp_path / "t14a1.db"))
        await app1.startup(auto_form=True)
        try:
            await app1.backups.restore_backup(backup)
        finally:
            await app1.shutdown()

        await h.restart()

        # Pre-start load_network_info(load_devices=True) BEFORE start_network()
        app2 = ControllerApplication(make_zigpy_config(h.znp_port, tmp_path / "t14a2.db"))
        await app2.connect()
        try:
            await app2.load_network_info(load_devices=True)
            pre_net = app2.state.network_info
            assert pre_net.channel == 20
            assert set(pre_net.channel_mask) == {11, 15, 20, 25}
            assert int(pre_net.pan_id) == 0x1415
            assert bytes(pre_net.network_key.key) == bytes.fromhex(nwk_key_hex)
            pre_ieees = {str(k).replace(":", "").lower() for k in pre_net.nwk_addresses}
            assert child_ieee in pre_ieees
            assert router_ieee in pre_ieees
            assert zigpy_t.EUI64.convert(child_ieee) in pre_net.children

            # Now start_network() and verify post-start load_network_info(load_devices=True)
            await app2.start_network()
            await app2.load_network_info(load_devices=True)
            post_net = app2.state.network_info
            assert post_net.channel == 20
            assert set(post_net.channel_mask) == {11, 15, 20, 25}
            assert bytes(post_net.network_key.key) == bytes.fromhex(nwk_key_hex)
            assert zigpy_t.EUI64.convert(child_ieee) in post_net.children

            # Part C: BDBAddInstallCode format=0x01 (Z2M BDB MMO vector) & format=0x02 (ZHA key)
            # Standard Zigbee BDB MMO install code (16B + 2B CRC-16 = 18B)
            bdb_ic = bytes.fromhex("83FED3407A939723A5C639B26916D505C3B5")
            ic_rsp_1 = await app2._znp.request(
                c.AppConfig.BDBAddInstallCode.Req(
                    InstallCodeFormat=c.app_config.InstallCodeFormat.InstallCodeAndCRC,
                    IEEE=t.EUI64.convert("00:15:8d:00:01:14:00:91"),
                    InstallCode=bdb_ic,
                )
            )
            assert ic_rsp_1.Status == t.Status.SUCCESS

            ic_rsp_2 = await app2._znp.request(
                c.AppConfig.BDBAddInstallCode.Req(
                    InstallCodeFormat=c.app_config.InstallCodeFormat.KeyDerivedFromInstallCode,
                    IEEE=t.EUI64.convert("00:15:8d:00:01:14:00:92"),
                    InstallCode=bytes.fromhex("66B6900981E1EE3CA4206B6B861C02BB"),
                )
            )
            assert ic_rsp_2.Status == t.Status.SUCCESS

            # Reject zero IEEE, broadcast IEEE, coordinator IEEE, bad CRC, all-zero key
            for bad_fmt, bad_ieee, bad_code in (
                (c.app_config.InstallCodeFormat.KeyDerivedFromInstallCode, "00:00:00:00:00:00:00:00", b"\x11" * 16),
                (c.app_config.InstallCodeFormat.KeyDerivedFromInstallCode, "ff:ff:ff:ff:ff:ff:ff:ff", b"\x11" * 16),
                (c.app_config.InstallCodeFormat.KeyDerivedFromInstallCode, COORDINATOR_IEEE_HEX, b"\x11" * 16),
                (c.app_config.InstallCodeFormat.InstallCodeAndCRC, "00:15:8d:00:01:14:00:93", bdb_ic[:-1] + bytes([bdb_ic[-1] ^ 0xFF])),
                (c.app_config.InstallCodeFormat.KeyDerivedFromInstallCode, "00:15:8d:00:01:14:00:94", b"\x00" * 16),
            ):
                bad_rsp = await app2._znp.request(
                    c.AppConfig.BDBAddInstallCode.Req(
                        InstallCodeFormat=bad_fmt,
                        IEEE=t.EUI64.convert(bad_ieee),
                        InstallCode=bad_code,
                    )
                )
                assert bad_rsp.Status == t.Status.INVALID_PARAMETER
        finally:
            await app2.shutdown()

    # Part B: NV_NWK_ACTIVE_KEY_INFO (0x003A) takes precedence over NV_PRECFGKEY (0x0062)
    nv_file_b = tmp_path / "t14b_nv.bin"
    precfg_key = bytes.fromhex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    rotated_key = bytes.fromhex("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

    async with NcpHostHarness(nv_file_b, network_key=rotated_key) as h_b:
        z2m = RawZnpClient("127.0.0.1", h_b.znp_port)
        await z2m.connect()
        try:
            # Write rotated key into NV_NWK_ACTIVE_KEY_INFO (0x003A: seq(1) + key(16))
            await z2m.osal_nv_init_and_write(0x003A, bytes([0x01]) + rotated_key)
            # Bootstrap with precfg_key in NV_PRECFGKEY (0x0062)
            await z2m.z2m_bootstrap_network(
                pan_id=0x1416,
                ext_pan_id=0x1616161616161616,
                channel=15,
                network_key=precfg_key,
            )
            assert (await z2m.sreq(SUBSYS_AF, 0x00, struct.pack("<BHHBBBB", 1, 0x0104, 0x0005, 0, 0, 0, 0)))[0] == 0x00

            # Send a broadcast frame; MockSpinelRcpServer holds ONLY rotated_key, so
            # successful NWK decryption proves NV_NWK_ACTIVE_KEY_INFO won over NV_PRECFGKEY!
            h_b.rcp.tx_frames.clear()
            req = struct.pack("<HBBHBBBB", 0xFFFD, 0xFF, 1, 0x0006, 0x99, 0x00, 30, 3) + b"\x11\x99\x01"
            assert (await z2m.sreq(SUBSYS_AF, 0x01, req))[0] == 0x00
            cnf = await z2m.wait_areq(SUBSYS_AF, 0x80, timeout=3.0)
            assert cnf[0] == 0x00
            dec_frame = await _wait_tx_frame(
                h_b.rcp,
                lambda f: (f.get("aps") or {}).get("payload") == b"\x11\x99\x01",
            )
            assert dec_frame["nwk"] is not None
        finally:
            await z2m.close()


# ---------------------------------------------------------------------------
# T15: D8 Energy Scan Immediate 0x84, 0xFF Mask+Manager NV Persistence & BDB Modes
# ---------------------------------------------------------------------------


async def test_t15_d8_energy_scan_nwk_update_0xff_and_bdb_modes(tmp_path: Path) -> None:
    nv_file = tmp_path / "t15_nv.bin"
    db_path = tmp_path / "t15_zigbee.db"

    async with NcpHostHarness(nv_file) as h:
        # Phase 1: ZHA AF.DataRequestExt(0x0038) energy scan -> immediate 0x84, 0xFF persistence
        app = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path),
            auto_form=True,
            start_radio=True,
        )
        try:
            # Register ZDO callback for 0x8038
            reg_cb = await app._znp.request(c.ZDO.MsgCallbackRegister.Req(ClusterId=0x8038))
            assert reg_cb.Status == t.Status.SUCCESS

            # Energy scan (scan_duration = 3) -> immediate ZDO.MsgCbIncoming(0x8038, status=0x84)
            cb_fut = app._znp.wait_for_response(
                c.ZDO.MsgCbIncoming.Callback(partial=True, ClusterId=0x8038)
            )
            t0 = time.monotonic()
            zdo_scan_req = struct.pack("<BIBB", 0x71, (1 << 15), 3, 1)
            srsp = await app._znp.request(
                c.AF.DataRequestExt.Req(
                    DstAddrModeAddress=t.AddrModeAddress(mode=t.AddrMode.NWK, address=t.NWK(0x0000)),
                    DstEndpoint=0,
                    DstPanId=0x0000,
                    SrcEndpoint=0,
                    ClusterId=0x0038,
                    TSN=0x71,
                    Options=c.af.TransmitOptions.NONE,
                    Radius=30,
                    Data=zdo_scan_req,
                )
            )
            assert srsp.Status == t.Status.SUCCESS
            cb = await asyncio.wait_for(cb_fut, timeout=2.0)
            assert (time.monotonic() - t0) < 1.5
            assert cb.Data[0] == 0x84  # NOT_SUPPORTED

            # 0xFF channel mask + nwk_update_id + nwk_manager_addr NV persistence via ZHA
            zha_mask = (1 << 15) | (1 << 20) | (1 << 25)
            zdo_upd_ff = struct.pack("<BIBBH", 0x72, zha_mask, 0xFF, 7, 0x0000)
            srsp_ff = await app._znp.request(
                c.AF.DataRequestExt.Req(
                    DstAddrModeAddress=t.AddrModeAddress(mode=t.AddrMode.NWK, address=t.NWK(0x0000)),
                    DstEndpoint=0,
                    DstPanId=0x0000,
                    SrcEndpoint=0,
                    ClusterId=0x0038,
                    TSN=0x72,
                    Options=c.af.TransmitOptions.NONE,
                    Radius=30,
                    Data=zdo_upd_ff,
                )
            )
            assert srsp_ff.Status == t.Status.SUCCESS
        finally:
            await app.shutdown()

        # Restart and verify ZHA's 0xFF update persisted in NV_NIB & NV_CHANLIST
        await h.restart()

        z2m = RawZnpClient("127.0.0.1", h.znp_port)
        await z2m.connect()
        try:
            st, chan_bytes = await z2m.osal_nv_read_ext(0x0084)
            assert st == 0x00
            assert struct.unpack_from("<I", chan_bytes, 0)[0] == zha_mask
            nib_after_zha = await _osal_nv_read_all(z2m, 0x0021, 110)
            assert struct.unpack_from("<I", nib_after_zha, 36)[0] == zha_mask
            assert nib_after_zha[109] == 7

            # Phase 2: Z2M ZDO.MgmtNWKUpdateReq (0x2537) energy scan -> immediate 0x84
            # Start restored network so Z2M ZDO commands have an active host
            assert (await z2m.sreq(SUBSYS_APP_CNF, 0x05, bytes([0x04])))[0] == 0x00
            while True:
                st_ind = await z2m.wait_areq(SUBSYS_ZDO, 0xC0, timeout=4.0)
                if st_ind and st_ind[0] == 0x09:
                    break
            # Consume the BDBCommissioningNotification emitted for FORMATION (mode=0x02)
            _form_notif = await z2m.wait_areq(SUBSYS_APP_CNF, 0x80, timeout=3.0)
            # Payload: DstAddr(2) + DstAddrMode(1) + ChannelMask(4) + ScanDuration(1) + ScanCount(1) + NwkManagerAddr(2)
            req_scan = struct.pack("<HBIBBH", 0x0000, 0x02, (1 << 15), 3, 1, 0x0000)
            assert (await z2m.sreq(SUBSYS_ZDO, 0x37, req_scan))[0] == 0x00
            notify = await z2m.wait_areq(SUBSYS_ZDO, 0xB8, timeout=2.0)
            # ZDO_MGMT_NWK_UPDATE_NOTIFY: SrcAddr(2) + Status(1) + ...
            assert notify[2] == 0x84

            # Z2M 0xFF mask + nwk_manager_addr NV persistence
            z2m_mask = (1 << 11) | (1 << 15)
            req_ff = struct.pack("<HBIBBH", 0x0000, 0x02, z2m_mask, 0xFF, 0, 0x1234)
            assert (await z2m.sreq(SUBSYS_ZDO, 0x37, req_ff))[0] == 0x00
            await asyncio.sleep(0.1)
            st2, chan_bytes2 = await z2m.osal_nv_read_ext(0x0084)
            assert st2 == 0x00
            assert struct.unpack_from("<I", chan_bytes2, 0)[0] == z2m_mask
            nib_after_z2m = await _osal_nv_read_all(z2m, 0x0021, 110)
            assert struct.unpack_from("<I", nib_after_z2m, 36)[0] == z2m_mask
            assert struct.unpack_from("<H", nib_after_z2m, 105)[0] == 0x1234

            # Phase 3: BDBSetChannel out-of-band rejection & BDBStartCommissioning modes
            assert (await z2m.sreq(SUBSYS_APP_CNF, 0x08, struct.pack("<BI", 1, 1 << 10)))[0] == 0x02
            assert (await z2m.sreq(SUBSYS_APP_CNF, 0x08, struct.pack("<BI", 1, 1 << 27)))[0] == 0x02

            # BDBStartCommissioning(NETWORK_STEERING = 0x02) -> notification with mode == 0x01 (NWK_STEERING)
            assert (await z2m.sreq(SUBSYS_APP_CNF, 0x05, bytes([0x02])))[0] == 0x00
            notif_steer = await z2m.wait_areq(SUBSYS_APP_CNF, 0x80, timeout=3.0)
            assert notif_steer[0] == 0x00  # Success
            assert notif_steer[1] == 0x01  # NWK_STEERING

            # BDBStartCommissioning(TOUCHLINK = 0x01) -> failure notification with mode == 0x04
            assert (await z2m.sreq(SUBSYS_APP_CNF, 0x05, bytes([0x01])))[0] == 0x00
            notif_tl = await z2m.wait_areq(SUBSYS_APP_CNF, 0x80, timeout=3.0)
            assert notif_tl[0] == 0x01  # Failure
            assert notif_tl[1] == 0x04  # TOUCHLINK
        finally:
            await z2m.close()


# ---------------------------------------------------------------------------
# T16: D9 Skip Bootloader, Unclean Disconnect Inter-PAN Restore & Watchdog
# ---------------------------------------------------------------------------


async def test_t16_d9_skip_bootloader_unclean_disconnect_interpan_and_watchdog(
    tmp_path: Path,
) -> None:
    nv_file = tmp_path / "t16_nv.bin"
    db_path = tmp_path / "t16_zigbee.db"

    peer = VirtualZigbeeDevice(
        short_addr=0x7001,
        ieee=0x0015_8D00_0070_0001,
        manufacturer="IKEA of Sweden",
        model="INSPELNING burst target",
        logical_type=1,
        endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000, 0x0006])},
    )

    async with NcpHostHarness(nv_file) as h:
        h.rcp.add_peer(peer)

        # 1. 256x0xEF skip_bootloader magic bytes + SYS.Ping completes in < 0.5s
        reader, writer = await asyncio.open_connection("127.0.0.1", h.znp_port)
        try:
            t0 = time.monotonic()
            writer.write((b"\xef" * 256) + encode_mt_frame(MT_SREQ, SUBSYS_SYS, 0x01, b""))
            await writer.drain()
            # Read SRSP: 0xFE, len=2, 0x61, 0x01, caps(2), fcs(1) = 7 bytes
            sof = await asyncio.wait_for(reader.readexactly(1), timeout=0.5)
            while sof[0] != 0xFE:
                sof = await asyncio.wait_for(reader.readexactly(1), timeout=0.5)
            hdr = await asyncio.wait_for(reader.readexactly(3), timeout=0.5)
            assert hdr[1] == (MT_SRSP | SUBSYS_SYS) and hdr[2] == 0x01
            _rest = await asyncio.wait_for(reader.readexactly(hdr[0] + 1), timeout=0.5)
            elapsed_ping = time.monotonic() - t0
            assert elapsed_ping < 0.5, f"256x0xEF + SYS.Ping took {elapsed_ping:.3f}s"
        finally:
            writer.close()
            await writer.wait_closed()

        # 2. Form network on Ch 15, advance FC, then SYS.ResetReq(Soft) + immediate TCP close
        nwk_key = bytes.fromhex("5152535455565758595a5b5c5d5e5f60")
        h.rcp.set_network_key(nwk_key)

        z2m = RawZnpClient("127.0.0.1", h.znp_port)
        await z2m.connect()
        try:
            await z2m.z2m_bootstrap_network(
                pan_id=0x7677,
                ext_pan_id=0x7777777777777777,
                channel=15,
                network_key=nwk_key,
            )
            assert (await z2m.sreq(SUBSYS_AF, 0x00, struct.pack("<BHHBBBB", 1, 0x0104, 0x0005, 0, 0, 0, 0)))[0] == 0x00
            for i in range(5):
                req = struct.pack("<HBBHBBBB", peer.short_addr, 1, 1, 0x0006, 0x80 + i, 0x00, 30, 3) + bytes([0x11, i, 0x01])
                assert (await z2m.sreq(SUBSYS_AF, 0x01, req))[0] == 0x00
                assert (await z2m.wait_areq(SUBSYS_AF, 0x80, timeout=3.0))[0] == 0x00

            # Read current FC from EX_NWK_SEC_MATERIAL_TABLE (sys=1, item=7, sub=0)
            # SYS_NV_READ: sys_id(1) + item_id(2) + sub_id(2) + offset(2) + len(1) = 8 bytes
            sec_rsp = await z2m.sreq(SUBSYS_SYS, 0x33, struct.pack("<BHHHB", 0x01, 0x0007, 0x0000, 0, 4))
            assert sec_rsp[0] == 0x00
            fc_before_reset = struct.unpack_from("<I", sec_rsp, 2)[0]
            assert fc_before_reset >= 5

            # Send SYS.ResetReq(Soft) and immediately close socket
            await z2m.areq(SUBSYS_SYS, 0x00, bytes([0x01]))
        finally:
            await z2m.close()

        await h.restart()

        # Verify FC persisted across SYS.ResetReq + immediate close + restart
        z2m_check = RawZnpClient("127.0.0.1", h.znp_port)
        await z2m_check.connect()
        try:
            # Start restored network
            assert (await z2m_check.sreq(SUBSYS_APP_CNF, 0x05, bytes([0x04])))[0] == 0x00
            while True:
                st_ind = await z2m_check.wait_areq(SUBSYS_ZDO, 0xC0, timeout=4.0)
                if st_ind and st_ind[0] == 0x09:
                    break
            sec_after = await z2m_check.sreq(SUBSYS_SYS, 0x33, struct.pack("<BHHHB", 0x01, 0x0007, 0x0000, 0, 4))
            assert sec_after[0] == 0x00
            fc_after_restart = struct.unpack_from("<I", sec_after, 2)[0]
            assert fc_after_restart >= fc_before_reset

            # 3. AF_INTER_PAN_CTL(Set, 25) + partial MT frame + abrupt TCP drop restores home Ch 15
            ip_rsp = await z2m_check.sreq(SUBSYS_AF, 0x10, bytes([0x01, 25]))
            assert ip_rsp[0] == 0x00
            deadline = asyncio.get_running_loop().time() + 1.5
            while asyncio.get_running_loop().time() < deadline and h.rcp.channel != 25:
                await asyncio.sleep(0.02)
            assert h.rcp.channel == 25

            # Write partial/truncated MT frame and abruptly drop TCP without InterPan Clr
            assert z2m_check._writer is not None
            z2m_check._writer.write(b"\xfe\x20\x21\x01\x00")
            await z2m_check._writer.drain()
        finally:
            await z2m_check.close()

        # Home channel 15 must be restored automatically on unclean disconnect
        deadline = asyncio.get_running_loop().time() + 2.0
        while asyncio.get_running_loop().time() < deadline and h.rcp.channel != 15:
            await asyncio.sleep(0.02)
        assert h.rcp.channel == 15, f"Expected home Ch 15 restored after disconnect, got {h.rcp.channel}"

        # 4. 5x watchdog_feed() < 0.5s during concurrent AF TX burst
        app = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path),
            auto_form=False,
            start_radio=True,
        )
        try:
            async def burst_tx() -> None:
                for idx in range(8):
                    await app._znp.request(
                        c.AF.DataRequestExt.Req(
                            DstAddrModeAddress=t.AddrModeAddress(
                                mode=t.AddrMode.NWK,
                                address=t.NWK(peer.short_addr),
                            ),
                            DstEndpoint=1,
                            DstPanId=0x0000,
                            SrcEndpoint=1,
                            ClusterId=0x0006,
                            TSN=0xA0 + idx,
                            Options=c.af.TransmitOptions.NONE,
                            Radius=30,
                            Data=bytes([0x11, 0xA0 + idx, 0x01]),
                        )
                    )

            burst_task = asyncio.create_task(burst_tx())
            t_wd = time.monotonic()
            for _ in range(5):
                await app.watchdog_feed()
            wd_elapsed = time.monotonic() - t_wd
            await burst_task
            assert wd_elapsed < 0.5, f"5x watchdog_feed() during burst took {wd_elapsed:.3f}s"
        finally:
            await app.shutdown()


# ---------------------------------------------------------------------------
# T17: SUPPRESS_ROUTE_DISC_NETWORK (0x20) -> NWK_NO_ROUTE (0xCD) + SrcRtg([]) bypass
# ---------------------------------------------------------------------------


async def test_t17_suppress_route_disc_nwk_no_route_and_src_rtg_bypass(
    tmp_path: Path,
) -> None:
    nv_file = tmp_path / "t17_nv.bin"
    db_path = tmp_path / "t17_zigbee.db"

    target = VirtualZigbeeDevice(
        short_addr=0x8001,
        ieee=0x0015_8D00_0080_0001,
        manufacturer="LUMI",
        model="lumi.plug.t17",
        logical_type=1,
        endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000, 0x0006])},
    )

    async with NcpHostHarness(nv_file) as h:
        h.rcp.add_peer(target)

        app = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path),
            auto_form=True,
            start_radio=True,
        )
        try:
            h.rcp.set_network_key(bytes(app.state.network_info.network_key.key))

            # 1. AF.DataRequestExt with SUPPRESS_ROUTE_DISC_NETWORK (0x20) to an unrouted
            #    destination -> immediate NWK_NO_ROUTE (0xCD) confirm and zero RF TX/retries.
            h.rcp.tx_frames.clear()
            t0 = time.monotonic()
            cnf_fut = app._znp.wait_for_response(
                c.AF.DataConfirm.Callback(partial=True, TSN=0x17)
            )
            srsp = await app._znp.request(
                c.AF.DataRequestExt.Req(
                    DstAddrModeAddress=t.AddrModeAddress(
                        mode=t.AddrMode.NWK,
                        address=t.NWK(target.short_addr),
                    ),
                    DstEndpoint=1,
                    DstPanId=0x0000,
                    SrcEndpoint=1,
                    ClusterId=0x0006,
                    TSN=0x17,
                    Options=c.af.TransmitOptions.SUPPRESS_ROUTE_DISC_NETWORK,
                    Radius=30,
                    Data=b"\x11\x17\x01",
                )
            )
            assert srsp.Status == t.Status.SUCCESS
            cnf = await asyncio.wait_for(cnf_fut, timeout=2.0)
            elapsed = time.monotonic() - t0
            assert cnf.Status == t.Status.NWK_NO_ROUTE
            assert elapsed < 1.0, f"Expected immediate NWK_NO_ROUTE, took {elapsed:.3f}s"

            await asyncio.sleep(0.15)
            assert not any(
                (f.get("nwk") or {}).get("dst_addr") == target.short_addr
                or (f.get("mac") or {}).get("dst_addr") == target.short_addr
                for f in h.rcp.tx_frames
            ), f"Expected zero RF transmissions to unrouted target, got {h.rcp.tx_frames}"

            # 2. AF.DataRequestSrcRtg (Relays=[]) to the same unrouted destination bypasses
            #    0xCD and transmits OTA cleanly.
            h.rcp.tx_frames.clear()
            cnf_src_fut = app._znp.wait_for_response(
                c.AF.DataConfirm.Callback(partial=True, TSN=0x18)
            )
            srsp_src = await app._znp.request(
                c.AF.DataRequestSrcRtg.Req(
                    DstAddr=target.short_addr,
                    DstEndpoint=1,
                    SrcEndpoint=1,
                    ClusterId=0x0006,
                    TSN=0x18,
                    Options=(
                        c.af.TransmitOptions.ACK_REQUEST
                        | c.af.TransmitOptions.SUPPRESS_ROUTE_DISC_NETWORK
                    ),
                    Radius=30,
                    SourceRoute=[],
                    Data=b"\x11\x18\x01",
                )
            )
            assert srsp_src.Status == t.Status.SUCCESS
            cnf_src = await asyncio.wait_for(cnf_src_fut, timeout=3.0)
            assert cnf_src.Status == t.Status.SUCCESS

            ota_frame = await _wait_tx_frame(
                h.rcp,
                lambda f: (f.get("aps") or {}).get("payload") == b"\x11\x18\x01",
            )
            assert ota_frame["mac"]["dst_addr"] == target.short_addr
            assert ota_frame["nwk"]["dst_addr"] == target.short_addr
            assert ota_frame["nwk"]["source_route"] is None
        finally:
            await app.shutdown()


# ---------------------------------------------------------------------------
# T18: AF.DataRequest ENABLE_SECURITY (0x40) with and without verified TCLK
# ---------------------------------------------------------------------------


async def test_t18_af_opt_en_security_with_and_without_tclk(tmp_path: Path) -> None:
    nv_file = tmp_path / "t18_nv.bin"
    db_path_1 = tmp_path / "t18_1.db"
    db_path_2 = tmp_path / "t18_2.db"

    nwk_key_hex = "6162636465666768696a6b6c6d6e6f70"
    tclk_hex = "102030405060708090a0b0c0d0e0f001"

    no_tclk_dev = VirtualZigbeeDevice(
        short_addr=0x8101,
        ieee=0x0015_8D00_0081_0001,
        manufacturer="LUMI",
        model="lumi.plug.no_tclk",
        logical_type=1,
        endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000, 0x0006])},
    )
    tclk_dev = VirtualZigbeeDevice(
        short_addr=0x8102,
        ieee=0x0015_8D00_0081_0002,
        manufacturer="LUMI",
        model="lumi.plug.with_tclk",
        logical_type=1,
        endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000, 0x0006])},
    )

    backup_dict = {
        "metadata": {
            "format": "zigpy/open-coordinator-backup",
            "version": 1,
            "source": "zigpy-znp-test",
            "internal": {"date": "2026-12-14T00:00:00.000Z"},
        },
        "stack_specific": {"zstack": {}},
        "coordinator_ieee": COORDINATOR_IEEE_HEX,
        "pan_id": "8182",
        "extended_pan_id": "8182838485868788",
        "nwk_update_id": 1,
        "security_level": 5,
        "channel": 15,
        "channel_mask": [15],
        "network_key": {
            "key": nwk_key_hex,
            "sequence_number": 0,
            "frame_counter": 1000,
        },
        "devices": [
            {
                "nwk_address": f"{tclk_dev.short_addr:04x}",
                "ieee_address": f"{tclk_dev.ieee:016x}",
                "is_child": False,
                "link_key": {
                    "key": tclk_hex,
                    "tx_counter": 5,
                    "rx_counter": 5,
                },
            },
        ],
    }
    backup = zigpy.backups.NetworkBackup.from_open_coordinator_json(backup_dict)

    async with NcpHostHarness(nv_file) as h:
        h.rcp.add_peer(no_tclk_dev)
        h.rcp.add_peer(tclk_dev)

        # Pre-configure network + verified TCLK for tclk_dev via backup restore
        app1 = ControllerApplication(make_zigpy_config(h.znp_port, db_path_1))
        await app1.startup(auto_form=True)
        try:
            await app1.backups.restore_backup(backup)
        finally:
            await app1.shutdown()

        await h.restart()

        app2 = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path_2),
            auto_form=False,
            start_radio=True,
        )
        try:
            h.rcp.set_network_key(bytes(app2.state.network_info.network_key.key))

            # 1. Device with NO TCLK -> synchronous ApsSecurityFail (0xAD) SRSP + zero OTA TX
            h.rcp.tx_frames.clear()
            srsp_fail = await app2._znp.request(
                c.AF.DataRequest.Req(
                    DstAddr=no_tclk_dev.short_addr,
                    DstEndpoint=1,
                    SrcEndpoint=1,
                    ClusterId=0x0006,
                    TSN=0x21,
                    Options=c.af.TransmitOptions.ENABLE_SECURITY,
                    Radius=30,
                    Data=b"\x11\x21\x01",
                )
            )
            assert int(srsp_fail.Status) == 0xAD, (
                f"Expected ApsSecurityFail (0xAD), got {srsp_fail.Status!r} ({int(srsp_fail.Status):#x})"
            )
            await asyncio.sleep(0.15)
            assert not any(
                (f.get("nwk") or {}).get("dst_addr") == no_tclk_dev.short_addr
                for f in h.rcp.tx_frames
            ), "Expected zero OTA TX when ENABLE_SECURITY fails closed without TCLK"

            # 2. Device WITH verified TCLK -> Success SRSP + APS-encrypted frame (FCF security=1) OTA
            h.rcp.tx_frames.clear()
            cnf_ok_fut = app2._znp.wait_for_response(
                c.AF.DataConfirm.Callback(partial=True, TSN=0x22)
            )
            srsp_ok = await app2._znp.request(
                c.AF.DataRequest.Req(
                    DstAddr=tclk_dev.short_addr,
                    DstEndpoint=1,
                    SrcEndpoint=1,
                    ClusterId=0x0006,
                    TSN=0x22,
                    Options=c.af.TransmitOptions.ENABLE_SECURITY,
                    Radius=30,
                    Data=b"\x11\x22\x01",
                )
            )
            assert srsp_ok.Status == t.Status.SUCCESS
            cnf_ok = await asyncio.wait_for(cnf_ok_fut, timeout=3.0)
            assert cnf_ok.Status == t.Status.SUCCESS

            enc_frame = await _wait_tx_frame(
                h.rcp,
                lambda f: (f.get("nwk") or {}).get("dst_addr") == tclk_dev.short_addr
                and (f.get("aps") or {}).get("cluster_id") == 0x0006,
            )
            assert enc_frame["aps"]["security"] is True, (
                f"Expected APS FCF security bit = 1, got aps={enc_frame['aps']}"
            )
            assert enc_frame["aps"]["payload"] != b"\x11\x22\x01"
            assert len(enc_frame["aps"]["payload"]) >= 5 + 3 + 4  # APS aux hdr + ciphertext + MIC-32
        finally:
            await app2.shutdown()


# ---------------------------------------------------------------------------
# T19: Rapid Trusted IKEA RODRET Groupcast Burst (> 6) + Duplicate NWK Seq Dedup
# ---------------------------------------------------------------------------


async def test_t19_rapid_trusted_rodret_groupcast_burst_gt6(tmp_path: Path) -> None:
    nv_file = tmp_path / "t19_nv.bin"
    db_path = tmp_path / "t19_zigbee.db"

    parent_router = VirtualZigbeeDevice(
        short_addr=0x8200,
        ieee=0x9035_EAFF_FE82_0000,
        manufacturer="IKEA of Sweden",
        model="INSPELNING Smart plug",
        logical_type=1,
        rx_on_when_idle=True,
        manufacturer_code=0x117C,
        endpoints={
            1: EndpointDescriptor(
                endpoint=1,
                profile_id=0x0104,
                device_id=0x010A,
                in_clusters=[0x0000, 0x0006],
            ),
        },
    )
    rodret = VirtualZigbeeDevice(
        short_addr=0x8201,
        ieee=0x9035_EAFF_FE82_0001,
        manufacturer="IKEA of Sweden",
        model="RODRET wireless dimmer",
        logical_type=2,
        rx_on_when_idle=False,
        parent_short=parent_router.short_addr,
        manufacturer_code=0x117C,
        endpoints={
            1: EndpointDescriptor(
                endpoint=1,
                profile_id=0x0104,
                device_id=0x0820,
                in_clusters=[0x0000, 0x0001, 0x0003],
                out_clusters=[0x0003, 0x0006, 0x0008],
            ),
        },
    )

    async with NcpHostHarness(nv_file) as h:
        h.rcp.add_peer(parent_router)
        h.rcp.add_peer(rodret)

        app = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path),
            auto_form=True,
            start_radio=True,
        )
        try:
            h.rcp.set_network_key(bytes(app.state.network_info.network_key.key))

            # Establish trusted device in NCP & zigpy
            await h.rcp.inject_device_annce(parent_router)
            await asyncio.sleep(0.05)
            await h.rcp.inject_device_annce(rodret)
            await asyncio.sleep(0.05)
            await h.rcp.inject_nwk_route_record(rodret, [parent_router.short_addr])
            await _wait_device_initialized(app, zigpy_t.EUI64.convert(f"{rodret.ieee:016x}"))

            received_group_tsns: list[int] = []
            orig_packet_received = app.packet_received

            def spy_packet_received(packet: zigpy_t.ZigbeePacket) -> None:
                if (
                    packet.dst.addr_mode == zigpy_t.AddrMode.Group
                    and packet.dst.address == 0x4321
                    and packet.cluster_id == 0x0006
                ):
                    raw = bytes(packet.data.serialize())
                    if len(raw) >= 2:
                        received_group_tsns.append(raw[1])
                orig_packet_received(packet)

            app.packet_received = spy_packet_received  # type: ignore[method-assign]

            # Inject 10 rapid unique-seq APS Groupcast button presses within < 2s
            t_start = time.monotonic()
            last_nwk_seq = 0
            expected_tsns = [0x10 + i for i in range(10)]
            for idx, zcl_tsn in enumerate(expected_tsns):
                cmd_id = 0x01 if (idx % 2 == 0) else 0x00
                last_nwk_seq = await h.rcp.inject_aps_groupcast(
                    dev=rodret,
                    group_id=0x4321,
                    src_ep=1,
                    cluster_id=0x0006,
                    zcl_payload=bytes([0x01, zcl_tsn, cmd_id]),
                )
                await asyncio.sleep(0.03)
            burst_elapsed = time.monotonic() - t_start
            assert burst_elapsed < 2.0, f"Burst injection took {burst_elapsed:.3f}s"

            deadline = asyncio.get_running_loop().time() + 3.0
            while asyncio.get_running_loop().time() < deadline and len(received_group_tsns) < 10:
                await asyncio.sleep(0.02)

            assert received_group_tsns == expected_tsns, (
                f"Expected all 10 groupcast presses {expected_tsns}, got {received_group_tsns}"
            )

            # Inject an 11th frame with a duplicate NWK seq (same as press #10, fresh NWK FC & ZCL TSN)
            dup_tsn = 0xEE
            await h.rcp.inject_aps_groupcast(
                dev=rodret,
                group_id=0x4321,
                src_ep=1,
                cluster_id=0x0006,
                zcl_payload=bytes([0x01, dup_tsn, 0x02]),
                nwk_seq=last_nwk_seq,
            )
            await asyncio.sleep(0.35)
            assert dup_tsn not in received_group_tsns, (
                f"Duplicate NWK seq ({last_nwk_seq}) was NOT deduplicated: {received_group_tsns}"
            )
            assert len(received_group_tsns) == 10
        finally:
            await app.shutdown()


# ---------------------------------------------------------------------------
# T20: NWK_CMD_NETWORK_REPORT (0x09, PAN ID conflict) -> NWK_CMD_NETWORK_UPDATE (0x0A)
# ---------------------------------------------------------------------------


async def test_t20_pan_id_conflict_network_update_broadcast(tmp_path: Path) -> None:
    nv_file = tmp_path / "t20_nv.bin"
    db_path = tmp_path / "t20_zigbee.db"

    reporter = VirtualZigbeeDevice(
        short_addr=0x8301,
        ieee=0x0015_8D00_0083_0001,
        manufacturer="IKEA of Sweden",
        model="INSPELNING reporter",
        logical_type=1,
        rx_on_when_idle=True,
        endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000, 0x0006])},
    )

    async with NcpHostHarness(nv_file) as h:
        h.rcp.add_peer(reporter)

        app = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path),
            auto_form=True,
            start_radio=True,
        )
        try:
            net = app.state.network_info
            h.rcp.set_network_key(bytes(net.network_key.key))

            old_pan_id = int(net.pan_id)
            epid_int = int(str(net.extended_pan_id).replace(":", ""), 16)

            h.rcp.tx_frames.clear()
            await h.rcp.inject_nwk_network_report(
                src_dev=reporter,
                epid=epid_int,
                pan_ids=[old_pan_id],
            )

            upd_frame = await _wait_tx_frame(
                h.rcp,
                lambda f: (f.get("nwk") or {}).get("frame_type") == 1
                and (f.get("nwk") or {}).get("security") is True
                and ((f.get("nwk") or {}).get("dst_addr") or 0) >= 0xFFF8
                and (f.get("nwk") or {}).get("payload", b"")[:1] == b"\x0a",
                timeout=5.0,
            )

            payload = upd_frame["nwk"]["payload"]
            assert len(payload) >= 13, f"Truncated NWK_CMD_NETWORK_UPDATE payload: {payload.hex()}"
            cmd_id, cmd_opt, upd_epid, _upd_id, new_pan_id = struct.unpack_from("<BBQBH", payload, 0)
            assert cmd_id == 0x0A
            assert (cmd_opt >> 5) == 0x00  # PAN Identifier Update
            assert (cmd_opt & 0x1F) == 1
            assert upd_epid == epid_int
            assert new_pan_id not in (0x0000, 0xFFFF, old_pan_id), (
                f"Expected fresh non-colliding PAN ID (old={old_pan_id:#06x}), got {new_pan_id:#06x}"
            )
        finally:
            await app.shutdown()


# ---------------------------------------------------------------------------
# T21: Full ZDO_EXT_UPDATE_NWK_KEY (0x254E) -> ZDO_EXT_SWITCH_NWK_KEY (0x254F)
# ---------------------------------------------------------------------------


async def test_t21_ext_update_and_switch_nwk_key_rotation_e2e(tmp_path: Path) -> None:
    nv_file = tmp_path / "t21_nv.bin"
    db_path = tmp_path / "t21_zigbee.db"

    peer = VirtualZigbeeDevice(
        short_addr=0x8401,
        ieee=0x0015_8D00_0084_0001,
        manufacturer="IKEA of Sweden",
        model="INSPELNING key-rot",
        logical_type=1,
        rx_on_when_idle=True,
        endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000, 0x0006])},
    )

    async with NcpHostHarness(nv_file) as h:
        h.rcp.add_peer(peer)

        app = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path),
            auto_form=True,
            start_radio=True,
        )
        try:
            old_key = bytes(app.state.network_info.network_key.key)
            h.rcp.set_network_key(old_key)

            # Register peer so coordinator knows its IEEE/short mapping
            await h.rcp.inject_device_annce(peer)
            await asyncio.sleep(0.1)

            new_key = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
            assert new_key != old_key
            new_seq = 1

            # 1. ZDO_EXT_UPDATE_NWK_KEY (0x254E) broadcast
            h.rcp.tx_frames.clear()
            upd_rsp = await app._znp.request(
                c.ZDO.ExtUpdateNwkKey.Req(
                    Dst=0xFFFD,
                    KeySeqNum=new_seq,
                    Key=zigpy_t.KeyData(new_key),
                )
            )
            assert upd_rsp.Status == t.Status.SUCCESS

            tk_frame = await _wait_tx_frame(
                h.rcp,
                lambda f: (f.get("nwk") or {}).get("security") is True
                and ((f.get("nwk") or {}).get("dst_addr") or 0) >= 0xFFF8
                and (f.get("aps") or {}).get("frame_type") == 1
                and len((f.get("aps") or {}).get("raw", b"")) >= 21
                and (f.get("aps") or {}).get("raw", b"")[2] == 0x05,
                timeout=4.0,
            )
            tk_raw = tk_frame["aps"]["raw"]
            assert tk_frame["nwk"]["key_seq"] == 0
            assert tk_raw[2] == 0x05  # APS_CMD_TRANSPORT_KEY
            assert tk_raw[3] == 0x01  # StandardNetworkKey
            assert tk_raw[4:20] == new_key
            assert tk_raw[20] == new_seq

            # 2. ZDO_EXT_SWITCH_NWK_KEY (0x254F) broadcast
            h.rcp.tx_frames.clear()
            sw_rsp = await app._znp.request(
                c.ZDO.ExtSwitchNwkKey.Req(
                    Dst=0xFFFD,
                    KeySeqNum=new_seq,
                )
            )
            assert sw_rsp.Status == t.Status.SUCCESS

            sw_frame = await _wait_tx_frame(
                h.rcp,
                lambda f: (f.get("nwk") or {}).get("security") is True
                and ((f.get("nwk") or {}).get("dst_addr") or 0) >= 0xFFF8
                and (f.get("aps") or {}).get("frame_type") == 1
                and len((f.get("aps") or {}).get("raw", b"")) >= 4
                and (f.get("aps") or {}).get("raw", b"")[2] == 0x09,
                timeout=4.0,
            )
            sw_raw = sw_frame["aps"]["raw"]
            assert sw_frame["nwk"]["key_seq"] == 0
            assert sw_raw[2] == 0x09  # APS_CMD_SWITCH_KEY
            assert sw_raw[3] == new_seq

            # 3. Subsequent TX must encrypt under new_key with key_seq=1 and reset NWK FC == 1
            h.rcp.set_network_key(new_key)
            h.rcp.tx_frames.clear()
            cnf_fut = app._znp.wait_for_response(
                c.AF.DataConfirm.Callback(partial=True, TSN=0x31)
            )
            tx_rsp = await app._znp.request(
                c.AF.DataRequest.Req(
                    DstAddr=peer.short_addr,
                    DstEndpoint=1,
                    SrcEndpoint=1,
                    ClusterId=0x0006,
                    TSN=0x31,
                    Options=c.af.TransmitOptions.ACK_REQUEST,
                    Radius=30,
                    Data=b"\x11\x31\x01",
                )
            )
            assert tx_rsp.Status == t.Status.SUCCESS
            cnf = await asyncio.wait_for(cnf_fut, timeout=3.0)
            assert cnf.Status == t.Status.SUCCESS

            new_key_frame = await _wait_tx_frame(
                h.rcp,
                lambda f: (f.get("nwk") or {}).get("dst_addr") == peer.short_addr
                and (f.get("aps") or {}).get("payload") == b"\x11\x31\x01",
                timeout=4.0,
            )
            assert new_key_frame["nwk"]["key_seq"] == new_seq
            assert new_key_frame["nwk"]["nwk_fc"] == 1, (
                f"Expected reset NWK FC == 1 after key switch, got {new_key_frame['nwk']['nwk_fc']}"
            )

            # 4. Old-key inbound frames must STILL decrypt during the transition window!
            rx_done = asyncio.Event()
            seen_payloads: list[bytes] = []
            orig_packet_received = app.packet_received

            def spy_packet_received(packet: zigpy_t.ZigbeePacket) -> None:
                if packet.cluster_id == 0x0006 and packet.src.address == peer.short_addr:
                    raw = bytes(packet.data.serialize())
                    seen_payloads.append(raw)
                    if raw == b"\x18\x42\x0a\x00\x00\x10\x01":
                        rx_done.set()
                orig_packet_received(packet)

            app.packet_received = spy_packet_received  # type: ignore[method-assign]

            old_aps = build_aps_data(
                dst_ep=1,
                cluster_id=0x0006,
                profile_id=0x0104,
                src_ep=1,
                aps_counter=peer.next_aps_counter(),
                payload=b"\x18\x42\x0a\x00\x00\x10\x01",
            )
            old_nwk = encrypt_nwk_frame(
                dst_addr=0x0000,
                src_addr=peer.short_addr,
                src_ieee=peer.ieee,
                nwk_seq=peer.next_nwk_seq(),
                nwk_fc=peer.next_nwk_fc(),
                network_key=old_key,
                aps_payload=old_aps,
                key_seq=0,
            )
            old_mac = build_mac_data_frame(
                pan_id=h.rcp.pan_id,
                dst_short=0x0000,
                src_short=peer.short_addr,
                seq=peer.next_mac_seq(),
                payload=old_nwk,
                ack_req=True,
            )
            await h.rcp.send_rx_psdu(old_mac)
            await asyncio.wait_for(rx_done.wait(), timeout=3.0)
            assert b"\x18\x42\x0a\x00\x00\x10\x01" in seen_payloads
        finally:
            await app.shutdown()


# ---------------------------------------------------------------------------
# T22: ZDO_EXT_SEC_APS_REMOVE_REQ (0x2551) -> encrypted APS Remove-Device
# ---------------------------------------------------------------------------


async def test_t22_ext_sec_aps_remove_req_sends_encrypted_remove_device(tmp_path: Path) -> None:
    nv_file = tmp_path / "t22_nv.bin"
    db_path_1 = tmp_path / "t22_1.db"
    db_path_2 = tmp_path / "t22_2.db"

    nwk_key_hex = "7172737475767778797a7b7c7d7e7f80"
    parent_tclk_hex = "2122232425262728292a2b2c2d2e2f30"
    parent_tclk = bytes.fromhex(parent_tclk_hex)

    parent_router = VirtualZigbeeDevice(
        short_addr=0x8500,
        ieee=0x0015_8D00_0085_0000,
        manufacturer="IKEA of Sweden",
        model="INSPELNING parent",
        logical_type=1,
        rx_on_when_idle=True,
        endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000, 0x0006])},
    )
    target_nwk = 0x8599
    target_ieee_int = 0x0015_8D00_0085_0099

    backup_dict = {
        "metadata": {
            "format": "zigpy/open-coordinator-backup",
            "version": 1,
            "source": "zigpy-znp-test",
            "internal": {"date": "2026-12-14T00:00:00.000Z"},
        },
        "stack_specific": {"zstack": {}},
        "coordinator_ieee": COORDINATOR_IEEE_HEX,
        "pan_id": "8586",
        "extended_pan_id": "85868788898a8b8c",
        "nwk_update_id": 1,
        "security_level": 5,
        "channel": 15,
        "channel_mask": [15],
        "network_key": {
            "key": nwk_key_hex,
            "sequence_number": 0,
            "frame_counter": 1000,
        },
        "devices": [
            {
                "nwk_address": f"{parent_router.short_addr:04x}",
                "ieee_address": f"{parent_router.ieee:016x}",
                "is_child": False,
                "link_key": {
                    "key": parent_tclk_hex,
                    "tx_counter": 5,
                    "rx_counter": 5,
                },
            },
        ],
    }
    backup = zigpy.backups.NetworkBackup.from_open_coordinator_json(backup_dict)

    async with NcpHostHarness(nv_file) as h:
        h.rcp.add_peer(parent_router)

        app1 = ControllerApplication(make_zigpy_config(h.znp_port, db_path_1))
        await app1.startup(auto_form=True)
        try:
            await app1.backups.restore_backup(backup)
        finally:
            await app1.shutdown()

        await h.restart()

        app2 = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path_2),
            auto_form=False,
            start_radio=True,
        )
        try:
            h.rcp.set_network_key(bytes(app2.state.network_info.network_key.key))
            h.rcp.tx_frames.clear()

            rsp = await app2._znp.request(
                c.ZDO.ExtSecApsRemoveReq.Req(
                    NWK=target_nwk,
                    IEEE=zigpy_t.EUI64.convert(f"{target_ieee_int:016x}"),
                    ParentNWK=parent_router.short_addr,
                )
            )
            assert rsp.Status == t.Status.SUCCESS

            rem_frame = await _wait_tx_frame(
                h.rcp,
                lambda f: (f.get("nwk") or {}).get("dst_addr") == parent_router.short_addr
                and (f.get("nwk") or {}).get("security") is True
                and (f.get("aps") or {}).get("frame_type") == 1,
                timeout=4.0,
            )
            aps_raw = rem_frame["aps"]["raw"]
            # APS Command with APS security=1: FCF(1B) + APS counter(1B) + AuxSecHdr + CT + MIC(4B)
            assert (aps_raw[0] & 0x03) == 1, f"Expected APS Command frame_type=1, got {aps_raw[0]:#x}"
            assert bool((aps_raw[0] >> 5) & 1), f"Expected APS security bit=1, got {aps_raw[0]:#x}"

            aps_hdr = aps_raw[:2]
            sc_wire = aps_raw[2]
            ext_nonce = bool((sc_wire >> 5) & 1)
            aps_fc = struct.unpack_from("<I", aps_raw, 3)[0]
            aux_pos = 7
            if ext_nonce:
                src_ieee = struct.unpack_from("<Q", aps_raw, aux_pos)[0]
                aux_pos += 8
            else:
                src_ieee = COORDINATOR_IEEE_INT
            sc_crypto = (sc_wire & ~0x07) | 0x05  # EncMic32
            aux_crypto = bytes([sc_crypto]) + aps_raw[3:aux_pos]
            aad = aps_hdr + aux_crypto
            nonce = struct.pack("<QIB", src_ieee, aps_fc, sc_crypto)
            plaintext = AESCCM(parent_tclk, tag_length=4).decrypt(nonce, aps_raw[aux_pos:], aad)
            assert len(plaintext) == 9, f"Expected 9-byte Remove-Device payload, got {plaintext.hex()}"
            cmd_id, removed_ieee = struct.unpack_from("<BQ", plaintext, 0)
            assert cmd_id == 0x07, f"Expected APS_CMD_REMOVE_DEVICE (0x07), got {cmd_id:#x}"
            assert removed_ieee == target_ieee_int
        finally:
            await app2.shutdown()


# ---------------------------------------------------------------------------
# T23: ZDO_EXT_ROUTE_CHECK (0x2546) broadcast, dead asymmetric, & healthy
# ---------------------------------------------------------------------------


async def test_t23_ext_route_check_broadcast_dead_asymmetric_and_healthy(tmp_path: Path) -> None:
    nv_file = tmp_path / "t23_nv.bin"
    db_path = tmp_path / "t23_zigbee.db"

    r_dead = VirtualZigbeeDevice(
        short_addr=0x8601,
        ieee=0x0015_8D00_0086_0001,
        manufacturer="IKEA of Sweden",
        model="INSPELNING dead",
        logical_type=1,
        rx_on_when_idle=True,
        endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000, 0x0006])},
    )
    r_good = VirtualZigbeeDevice(
        short_addr=0x8602,
        ieee=0x0015_8D00_0086_0002,
        manufacturer="IKEA of Sweden",
        model="INSPELNING good",
        logical_type=1,
        rx_on_when_idle=True,
        endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000, 0x0006])},
    )
    leaf = VirtualZigbeeDevice(
        short_addr=0x8610,
        ieee=0x0015_8D00_0086_0010,
        manufacturer="LUMI",
        model="lumi.sensor.leaf",
        logical_type=2,
        rx_on_when_idle=False,
        parent_short=r_dead.short_addr,
        endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000])},
    )

    async def inject_link_status(
        h: NcpHostHarness,
        router: VirtualZigbeeDevice,
        coord_incoming_cost: int,
        coord_outgoing_cost: int,
    ) -> None:
        assert h.rcp.network_key is not None
        # NWK Link Status (cmd=0x08): options = first_frame(0x20) | last_frame(0x40) | count(1) = 0x61
        # Entry: addr(u16 LE) + status_byte((incoming & 0x07) | ((outgoing & 0x07) << 4))
        status_byte = (coord_incoming_cost & 0x07) | ((coord_outgoing_cost & 0x07) << 4)
        cmd_payload = struct.pack("<BBHB", 0x08, 0x61, 0x0000, status_byte)
        nwk = encrypt_nwk_frame(
            dst_addr=0xFFFC,
            src_addr=router.short_addr,
            src_ieee=router.ieee,
            nwk_seq=router.next_nwk_seq(),
            nwk_fc=router.next_nwk_fc(),
            network_key=h.rcp.network_key,
            aps_payload=cmd_payload,
            radius=1,
            frame_type=1,  # NWK Command
        )
        mac = build_mac_data_frame(
            pan_id=h.rcp.pan_id,
            dst_short=0xFFFF,
            src_short=router.short_addr,
            seq=router.next_mac_seq(),
            payload=nwk,
            ack_req=False,
        )
        await h.rcp.send_rx_psdu(mac)

    async with NcpHostHarness(nv_file) as h:
        h.rcp.add_peer(r_dead)
        h.rcp.add_peer(r_good)
        h.rcp.add_peer(leaf)

        app = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path),
            auto_form=True,
            start_radio=True,
        )
        try:
            h.rcp.set_network_key(bytes(app.state.network_info.network_key.key))

            # 1. Broadcast (0xFFFF) -> InvalidParam
            rsp_bcast = await app._znp.request(
                c.ZDO.ExtRouteChk.Req(
                    Dst=0xFFFF,
                    RtStatus=c.zdo.RouteStatus.ACTIVE,
                    Options=c.zdo.RouteOptions(0),
                )
            )
            assert rsp_bcast.Status == t.Status.INVALID_PARAMETER

            # 2. Dead asymmetric first-hop (r_dead reports incoming_cost=0 for coordinator ->
            #    coordinator's outgoing_cost to r_dead == 0) -> Failure for both r_dead and leaf via [r_dead]
            await h.rcp.inject_device_annce(r_dead)
            await asyncio.sleep(0.05)
            await inject_link_status(h, r_dead, coord_incoming_cost=0, coord_outgoing_cost=1)
            await asyncio.sleep(0.05)
            await h.rcp.inject_nwk_route_record(leaf, [r_dead.short_addr], mac_src_short=r_dead.short_addr)
            await asyncio.sleep(0.1)

            rsp_dead_rtr = await app._znp.request(
                c.ZDO.ExtRouteChk.Req(
                    Dst=r_dead.short_addr,
                    RtStatus=c.zdo.RouteStatus.ACTIVE,
                    Options=c.zdo.RouteOptions(0),
                )
            )
            assert rsp_dead_rtr.Status == t.Status.FAILURE, (
                f"Expected FAILURE for dead asymmetric neighbor r_dead, got {rsp_dead_rtr.Status!r}"
            )

            rsp_dead_leaf = await app._znp.request(
                c.ZDO.ExtRouteChk.Req(
                    Dst=leaf.short_addr,
                    RtStatus=c.zdo.RouteStatus.ACTIVE,
                    Options=c.zdo.RouteOptions(0),
                )
            )
            assert rsp_dead_leaf.Status == t.Status.FAILURE, (
                f"Expected FAILURE for leaf routed via dead asymmetric first-hop r_dead, got {rsp_dead_leaf.Status!r}"
            )

            # 3. Healthy bidirectional neighbor r_good + source route [r_good] -> Success
            await h.rcp.inject_device_annce(r_good)
            await asyncio.sleep(0.05)
            await inject_link_status(h, r_good, coord_incoming_cost=1, coord_outgoing_cost=1)
            await asyncio.sleep(0.05)
            await h.rcp.inject_nwk_route_record(leaf, [r_good.short_addr], mac_src_short=r_good.short_addr)
            await asyncio.sleep(0.1)

            rsp_good_rtr = await app._znp.request(
                c.ZDO.ExtRouteChk.Req(
                    Dst=r_good.short_addr,
                    RtStatus=c.zdo.RouteStatus.ACTIVE,
                    Options=c.zdo.RouteOptions(0),
                )
            )
            assert rsp_good_rtr.Status == t.Status.SUCCESS, (
                f"Expected SUCCESS for healthy neighbor r_good, got {rsp_good_rtr.Status!r}"
            )

            rsp_good_leaf = await app._znp.request(
                c.ZDO.ExtRouteChk.Req(
                    Dst=leaf.short_addr,
                    RtStatus=c.zdo.RouteStatus.ACTIVE,
                    Options=c.zdo.RouteOptions(0),
                )
            )
            assert rsp_good_leaf.Status == t.Status.SUCCESS, (
                f"Expected SUCCESS for leaf routed via healthy first-hop r_good, got {rsp_good_leaf.Status!r}"
            )
        finally:
            await app.shutdown()


# ---------------------------------------------------------------------------
# T24: Outbound APS fragmentation TX (200 B acknowledged ZCL payload E2E)
# ---------------------------------------------------------------------------


async def test_t24_outbound_aps_fragmentation_tx_200b_e2e(tmp_path: Path) -> None:
    nv_file = tmp_path / "t24_nv.bin"
    db_path = tmp_path / "t24_zigbee.db"

    peer = VirtualZigbeeDevice(
        short_addr=0x8701,
        ieee=0x0015_8D00_0087_0001,
        manufacturer="IKEA of Sweden",
        model="INSPELNING frag",
        logical_type=1,
        rx_on_when_idle=True,
        endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000, 0x0019])},
        drop_aps_ack=True,
    )

    async with NcpHostHarness(nv_file) as h:
        h.rcp.add_peer(peer)

        app = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path),
            auto_form=True,
            start_radio=True,
        )
        try:
            h.rcp.set_network_key(bytes(app.state.network_info.network_key.key))
            await h.rcp.inject_device_annce(peer)
            await asyncio.sleep(0.05)
            h.rcp.tx_frames.clear()

            confirms: list[Any] = []
            confirm_ev = asyncio.Event()

            def _on_af_confirm(msg: Any) -> None:
                if msg.TSN == 0x42:
                    confirms.append(msg)
                    confirm_ev.set()

            cb_handle = app._znp.callback_for_response(
                c.AF.DataConfirm.Callback(partial=True),
                _on_af_confirm,
            )
            try:
                payload_200b = bytes((i * 7 + 3) & 0xFF for i in range(200))
                req_rsp = await app._znp.request(
                    c.AF.DataRequest.Req(
                        DstAddr=peer.short_addr,
                        DstEndpoint=1,
                        SrcEndpoint=1,
                        ClusterId=0x0019,
                        TSN=0x42,
                        Options=c.af.TransmitOptions.ACK_REQUEST,
                        Radius=30,
                        Data=payload_200b,
                    )
                )
                assert req_rsp.Status == t.Status.SUCCESS

                # Wait for block 0 (fragmentation=1, block_num=total_blocks=3).
                blk0 = await _wait_tx_frame(
                    h.rcp,
                    lambda f: (f.get("nwk") or {}).get("dst_addr") == peer.short_addr
                    and (f.get("aps") or {}).get("extended_header") is True
                    and (f.get("aps") or {}).get("fragmentation") == 1,
                    timeout=4.0,
                )
                aps0 = blk0["aps"]
                assert aps0["ack_req"] is True
                assert aps0["block_num"] == 3, f"Expected 3 total blocks, got {aps0['block_num']}"
                aps_counter = aps0["aps_counter"]
                assert len(confirms) == 0, "AF_DATA_CONFIRM must not fire before final block ACK"

                # Inject fragmented APS ACK for block 0 -> triggers block 1.
                await h.rcp.inject_aps_frag_ack(
                    dev=peer,
                    dst_ep=aps0["src_ep"],
                    cluster_id=aps0["cluster_id"],
                    profile_id=aps0["profile_id"],
                    src_ep=aps0["dst_ep"],
                    aps_counter=aps_counter,
                    block_num=0,
                    ack_bitfield=0x01,
                )

                blk1 = await _wait_tx_frame(
                    h.rcp,
                    lambda f: (f.get("nwk") or {}).get("dst_addr") == peer.short_addr
                    and (f.get("aps") or {}).get("extended_header") is True
                    and (f.get("aps") or {}).get("fragmentation") == 2
                    and (f.get("aps") or {}).get("block_num") == 1,
                    timeout=4.0,
                )
                aps1 = blk1["aps"]
                assert aps1["aps_counter"] == aps_counter
                assert aps1["ack_req"] is True
                assert len(confirms) == 0, "AF_DATA_CONFIRM must not fire after intermediate block 1"

                # Inject fragmented APS ACK for block 1 -> triggers block 2.
                await h.rcp.inject_aps_frag_ack(
                    dev=peer,
                    dst_ep=aps1["src_ep"],
                    cluster_id=aps1["cluster_id"],
                    profile_id=aps1["profile_id"],
                    src_ep=aps1["dst_ep"],
                    aps_counter=aps_counter,
                    block_num=1,
                    ack_bitfield=0x01,
                )

                blk2 = await _wait_tx_frame(
                    h.rcp,
                    lambda f: (f.get("nwk") or {}).get("dst_addr") == peer.short_addr
                    and (f.get("aps") or {}).get("extended_header") is True
                    and (f.get("aps") or {}).get("fragmentation") == 2
                    and (f.get("aps") or {}).get("block_num") == 2,
                    timeout=4.0,
                )
                aps2 = blk2["aps"]
                assert aps2["aps_counter"] == aps_counter
                assert aps2["ack_req"] is True
                assert len(confirms) == 0, "AF_DATA_CONFIRM must not fire before block 2 ACK"

                # Verify reassembled 3-block payload equals exact 200 B input.
                reassembled = aps0["payload"] + aps1["payload"] + aps2["payload"]
                assert reassembled == payload_200b, (
                    f"Reassembled payload mismatch: got {len(reassembled)} B"
                )

                # Inject final fragmented APS ACK for block 2 -> single AF_DATA_CONFIRM(Success).
                await h.rcp.inject_aps_frag_ack(
                    dev=peer,
                    dst_ep=aps2["src_ep"],
                    cluster_id=aps2["cluster_id"],
                    profile_id=aps2["profile_id"],
                    src_ep=aps2["dst_ep"],
                    aps_counter=aps_counter,
                    block_num=2,
                    ack_bitfield=0x01,
                )

                await asyncio.wait_for(confirm_ev.wait(), timeout=4.0)
                await asyncio.sleep(0.15)
                assert len(confirms) == 1, f"Expected exactly 1 AF_DATA_CONFIRM, got {len(confirms)}"
                assert confirms[0].Status == t.Status.SUCCESS
                assert confirms[0].Endpoint == 1
                assert confirms[0].TSN == 0x42
            finally:
                cb_handle.cancel()
        finally:
            await app.shutdown()


# ---------------------------------------------------------------------------
# T25: Coordinator ED scan via Spinel real histogram E2E (AF ZDO + MT 0x2537)
# ---------------------------------------------------------------------------


async def test_t25_coordinator_ed_scan_spinel_real_histogram_e2e(tmp_path: Path) -> None:
    nv_file = tmp_path / "t25_nv.bin"
    db_path = tmp_path / "t25_zigbee.db"

    # Distinct per-channel RSSI dBm values (-85 dBm on ch 11 up to -25 dBm on ch 26).
    dbm_by_channel = {ch: (-85 + (ch - 11) * 4) for ch in range(11, 27)}

    def expected_ed(ch: int) -> int:
        clamped = max(-90, min(-15, dbm_by_channel[ch]))
        return ((clamped + 90) * 255) // 75

    async with NcpHostHarness(
        nv_file,
        advertise_energy_scan=True,
        energy_scan_dbm=dbm_by_channel,
    ) as h:
        app = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path),
            auto_form=True,
            start_radio=True,
        )
        try:
            # 1. AF ZDO Mgmt_NWK_Update_req (0x0038) via ControllerApplication.energy_scan()
            results = await app.energy_scan(
                channels=t.Channels.ALL_CHANNELS,
                duration_exp=2,
                count=1,
            )
            assert len(results) == 16
            for ch in range(11, 27):
                assert results[ch] == expected_ed(ch), (
                    f"Ch {ch}: expected ED {expected_ed(ch)}, got {results[ch]}"
                )
                assert results[ch] > 0

            # 2. Typed MT ZDO_MGMT_NWK_UPDATE_REQ (0x2537) -> ZDO_MGMT_NWK_UPDATE_NOTIFY (0x45B8)
            subset_channels = (
                t.Channels.CHANNEL_11 | t.Channels.CHANNEL_15 | t.Channels.CHANNEL_26
            )
            notify = await app._znp.request_callback_rsp(
                request=c.ZDO.MgmtNWKUpdateReq.Req(
                    Dst=0x0000,
                    DstAddrMode=t.AddrMode.NWK,
                    Channels=subset_channels,
                    ScanDuration=2,
                    ScanCount=1,
                    NwkManagerAddr=0x0000,
                ),
                callback=c.ZDO.MgmtNWKUpdateNotify.Callback(partial=True),
            )
            assert notify.Status == t.Status.SUCCESS
            assert notify.ScannedChannels == subset_channels
            assert list(notify.EnergyValues) == [
                expected_ed(11),
                expected_ed(15),
                expected_ed(26),
            ]
            assert all(v > 0 for v in notify.EnergyValues)
        finally:
            await app.shutdown()


# ---------------------------------------------------------------------------
# T26: Remaining Z-Stack MT commands E2E
# ---------------------------------------------------------------------------


async def test_t26_remaining_zstack_mt_commands_e2e(tmp_path: Path) -> None:
    nv_file = tmp_path / "t26_nv.bin"
    db_path = tmp_path / "t26_zigbee.db"

    async with NcpHostHarness(nv_file) as h:
        app = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path),
            auto_form=True,
            start_radio=True,
        )
        try:
            # 1. APP_CNF_SET_ALLOWREJOIN_TC_POLICY (0x2F03)
            rsp_rejoin_on = await app._znp.request(
                c.AppConfig.SetAllowRejoinTCPolicy.Req(AllowRejoin=t.Bool.true)
            )
            assert rsp_rejoin_on.Status == t.Status.SUCCESS

            rsp_rejoin_off = await app._znp.request(
                c.AppConfig.SetAllowRejoinTCPolicy.Req(AllowRejoin=t.Bool.false)
            )
            assert rsp_rejoin_off.Status == t.Status.SUCCESS

            # 2. ZDO_EXT_COUNT_ALL_GROUPS (0x254C), ZDO_EXT_FIND_ALL_GROUPS_ENDPOINT (0x2549),
            #    ZDO_EXT_REMOVE_ALL_GROUPS (0x2548)
            count0 = await app._znp.request(c.ZDO.ExtCountAllGroups.Req())
            assert count0.GroupCount == 0

            add1 = await app._znp.request(
                c.ZDO.ExtAddGroup.Req(
                    Endpoint=1,
                    GroupId=0x1234,
                    GroupName=zigpy_t.CharacterString("group-one"),
                )
            )
            assert add1.Status == t.Status.SUCCESS
            add2 = await app._znp.request(
                c.ZDO.ExtAddGroup.Req(
                    Endpoint=1,
                    GroupId=0x5678,
                    GroupName=zigpy_t.CharacterString("group-two"),
                )
            )
            assert add2.Status == t.Status.SUCCESS

            count2 = await app._znp.request(c.ZDO.ExtCountAllGroups.Req())
            assert count2.GroupCount == 2

            found = await app._znp.request(
                c.ZDO.ExtFindAllGroupsEndpoint.Req(Endpoint=1, Groups=0x0000)
            )
            assert set(found.Groups) == {0x1234, 0x5678}

            rem_all = await app._znp.request(c.ZDO.ExtRemoveAllGroups.Req(Endpoint=1))
            assert rem_all.Status == t.Status.SUCCESS

            count_after = await app._znp.request(c.ZDO.ExtCountAllGroups.Req())
            assert count_after.GroupCount == 0

            found_after = await app._znp.request(
                c.ZDO.ExtFindAllGroupsEndpoint.Req(Endpoint=1, Groups=0x0000)
            )
            assert list(found_after.Groups) == []

            # 3. SYS_RANDOM (0x210C)
            random_values = [
                (await app._znp.request(c.SYS.Random.Req())).Value for _ in range(8)
            ]
            assert all(0 <= v <= 0xFFFF for v in random_values)
            assert len(set(random_values)) > 1, (
                f"Expected non-constant SYS_RANDOM output, got {random_values}"
            )

            # 4. UTIL_ASSOC_COUNT (0x2748)
            h.rcp.set_network_key(bytes(app.state.network_info.network_key.key))
            assoc_before = await app._znp.request(
                c.UTIL.AssocCount.Req(
                    StartRelation=c.util.NodeRelation.PARENT,
                    EndRelation=c.util.NodeRelation.OTHER,
                )
            )
            before_count = assoc_before.Count

            peer = VirtualZigbeeDevice(
                short_addr=0x8801,
                ieee=0x0015_8D00_0088_0001,
                manufacturer="IKEA of Sweden",
                model="INSPELNING assoc",
                logical_type=1,
                rx_on_when_idle=True,
                endpoints={1: EndpointDescriptor(endpoint=1, in_clusters=[0x0000])},
            )
            h.rcp.add_peer(peer)
            await h.rcp.inject_device_annce(peer)
            await asyncio.sleep(0.1)

            assoc_after = await app._znp.request(
                c.UTIL.AssocCount.Req(
                    StartRelation=c.util.NodeRelation.PARENT,
                    EndRelation=c.util.NodeRelation.OTHER,
                )
            )
            assert assoc_after.Count == before_count + 1
        finally:
            await app.shutdown()


# ---------------------------------------------------------------------------
# T27: Hardware-CRC zeroed-FCS (0x00, 0x00) Spinel StreamRaw RX acceptance
# ---------------------------------------------------------------------------


async def test_t27_spinel_rx_zeroed_hw_fcs_accepted(tmp_path: Path) -> None:
    """Verify Spinel StreamRaw RX frames with zeroed trailing FCS (0x00, 0x00)
    — matching real Silicon Labs SL-OPENTHREAD/2.7.2.0 hardware-CRC RCP firmware —
    are accepted end-to-end (Device_annce, full ZDO/ZCL interview, and ZCL report).

    Any future regression that re-enables software IEEE 802.15.4 FCS verification
    on hardware-CRC-validated StreamRaw RX frames will immediately fail this test.
    """
    nv_file = tmp_path / "t27_nv.bin"
    db_path = tmp_path / "t27_zigbee.db"

    peer = VirtualZigbeeDevice(
        short_addr=0x7701,
        ieee=0x54EF_4410_0077_0001,
        manufacturer="LUMI",
        model="lumi.airrtc.aeu001",
        logical_type=1,
        rx_on_when_idle=True,
        manufacturer_code=0x115F,
        endpoints={
            1: EndpointDescriptor(
                endpoint=1,
                profile_id=0x0104,
                device_id=0x0301,
                in_clusters=[0x0000, 0x0003, 0x0006, 0x0B04],
                out_clusters=[0x0019],
            ),
        },
    )

    async with NcpHostHarness(nv_file, zero_rx_fcs=True) as h:
        app = await ControllerApplication.new(
            make_zigpy_config(h.znp_port, db_path),
            auto_form=True,
            start_radio=True,
        )
        try:
            h.rcp.set_network_key(bytes(app.state.network_info.network_key.key))
            h.rcp.add_peer(peer)

            # 1. Inject Device_annce + complete full ZDO/ZCL interview with 0x00, 0x00 FCS
            await h.rcp.inject_device_annce(peer)
            peer_ieee = zigpy_t.EUI64.convert(f"{peer.ieee:016x}")
            dev = await _wait_device_initialized(app, peer_ieee, timeout=10.0)
            assert dev.manufacturer == "LUMI"
            assert dev.model == "lumi.airrtc.aeu001"

            # 2. Inject a raw ZCL ReportAttributes (ElectricalMeasurement activePower=345)
            #    explicitly asserting trailing 0x00, 0x00 FCS on the wire
            power_reported = asyncio.Event()
            reported: dict[int, Any] = {}

            def on_power_report(event: Any) -> None:
                reported[event.attribute_id] = event.value
                if event.attribute_id == 0x050B:
                    power_reported.set()

            ep1 = dev.endpoints[1]
            elec_cluster = ep1.in_clusters[zcl_ha.ElectricalMeasurement.cluster_id]
            elec_cluster.on_event("attribute_report", on_power_report)

            zcl_report = struct.pack("<BBBHBh", 0x18, peer.next_zcl_seq(), 0x0A, 0x050B, 0x29, 345)
            aps = build_aps_data(
                dst_ep=1,
                cluster_id=0x0B04,
                profile_id=0x0104,
                src_ep=1,
                aps_counter=peer.next_aps_counter(),
                payload=zcl_report,
            )
            nwk = encrypt_nwk_frame(
                dst_addr=0x0000,
                src_addr=peer.short_addr,
                src_ieee=peer.ieee,
                nwk_seq=peer.next_nwk_seq(),
                nwk_fc=peer.next_nwk_fc(),
                network_key=bytes(app.state.network_info.network_key.key),
                aps_payload=aps,
            )
            mac_with_zero_fcs = (
                build_mac_data_frame(
                    pan_id=h.rcp.pan_id,
                    dst_short=0x0000,
                    src_short=peer.short_addr,
                    seq=peer.next_mac_seq(),
                    payload=nwk,
                    ack_req=True,
                )[:-2]
                + b"\x00\x00"
            )
            assert mac_with_zero_fcs[-2:] == b"\x00\x00"
            await h.rcp.send_rx_psdu(mac_with_zero_fcs, zero_fcs=False)

            await asyncio.wait_for(power_reported.wait(), timeout=4.0)
            assert reported.get(0x050B) == 345, (
                f"Expected activePower=345 from zeroed-FCS StreamRaw RX frame, got {reported}"
            )
            assert elec_cluster.get(0x050B) == 345
        finally:
            await app.shutdown()
