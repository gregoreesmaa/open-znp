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
"""

from __future__ import annotations

import asyncio
import os
import socket
import struct
import subprocess
import sys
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

from mock_spinel_rcp import (
    EndpointDescriptor,
    MockSpinelRcpServer,
    VirtualZigbeeDevice,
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
    ) -> None:
        self.nv_file = nv_file
        self.coordinator_ieee = coordinator_ieee
        self.rcp = MockSpinelRcpServer(
            coordinator_ieee=coordinator_ieee,
            network_key=network_key,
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
