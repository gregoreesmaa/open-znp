# SPDX-License-Identifier: MIT OR Apache-2.0
"""Unit tests for scripts/efr32_flash.py anti-bricking GBL3 flasher."""

from __future__ import annotations

import io
import struct
import sys
import tempfile
import time
import types
import unittest
from unittest import mock
import zlib
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import efr32_flash  # noqa: E402

ZBT1_PRODUCT_ID = bytes.fromhex("e9926794bb2c4ec89f36d9c6794a81fb")


def _tlv(tag_id: int, payload: bytes) -> bytes:
    return struct.pack("<II", tag_id, len(payload)) + payload


def build_synthetic_gbl(
    *,
    prog_addr: int,
    prog_data: bytes = b"\xAA" * 64,
    prog_tag: int = efr32_flash.GBL_TAG_PROG,
    header_tag: int = efr32_flash.GBL_TAG_HEADER_V3,
    gbl_version: int = 0x03000000,
    gbl_type: int = 0x00000000,
    product_id: bytes | None = None,
    extra_tags: list[tuple[int, bytes]] | None = None,
    corrupt_crc: bool = False,
    omit_end_tag: bool = False,
    trailing_bytes: bytes = b"",
) -> bytes:
    """Build a synthetic GBL3 binary image for unit testing."""
    parts: list[bytes] = []
    parts.append(_tlv(header_tag, struct.pack("<II", gbl_version, gbl_type)))

    if product_id is not None:
        app_payload = struct.pack("<III", 0x00000001, 0x00010000, 0x00000000) + product_id
        parts.append(_tlv(efr32_flash.GBL_TAG_APPLICATION, app_payload))

    if extra_tags:
        for tid, payload in extra_tags:
            parts.append(_tlv(tid, payload))

    if prog_tag is not None:
        parts.append(_tlv(prog_tag, struct.pack("<I", prog_addr) + prog_data))

    body = b"".join(parts)
    if omit_end_tag:
        return body + trailing_bytes

    end_hdr = struct.pack("<II", efr32_flash.GBL_TAG_END, 4)
    crc = zlib.crc32(body + end_hdr) & 0xFFFFFFFF
    if corrupt_crc:
        crc ^= 0x00000001
    return body + end_hdr + struct.pack("<I", crc) + trailing_bytes


class FakeSerialStream:
    """Minimal in-memory serial double for testing XMODEM-CRC and bootloader probes."""

    def __init__(self, rx_bytes: bytes) -> None:
        self._rx = io.BytesIO(rx_bytes)
        self.tx = bytearray()

    def read(self, size: int = 1) -> bytes:
        return self._rx.read(size)

    def write(self, data: bytes) -> int:
        self.tx.extend(data)
        return len(data)

    def flush(self) -> None:
        pass


class TestGblValidation(unittest.TestCase):
    def test_valid_zbt1_mg21_gbl_default_product_id(self) -> None:
        self.assertEqual(
            efr32_flash.BOARD_PROFILES["zbt1-mg21"].product_id,
            ZBT1_PRODUCT_ID,
        )
        gbl = build_synthetic_gbl(
            prog_addr=0x00004000,
            prog_data=b"\x55" * 1024,
            product_id=ZBT1_PRODUCT_ID,
        )
        res = efr32_flash.validate_gbl_image(gbl, board="zbt1-mg21")
        self.assertEqual(res.board, "zbt1-mg21")
        self.assertEqual(res.min_addr, 0x00004000)
        self.assertEqual(res.max_addr, 0x00004400)
        self.assertEqual(res.total_bytes, len(gbl))
        self.assertIsNotNone(res.app_info)
        assert res.app_info is not None
        self.assertEqual(res.app_info.product_id, ZBT1_PRODUCT_ID)

    def test_zbt1_mg21_rejects_zeroed_and_missing_product_id_by_default(self) -> None:
        gbl_zero = build_synthetic_gbl(
            prog_addr=0x00004000,
            prog_data=b"\x55" * 64,
            product_id=b"\x00" * 16,
        )
        with self.assertRaisesRegex(
            efr32_flash.GblValidationError, "SL_APPLICATION_PRODUCT_ID mismatch"
        ):
            efr32_flash.validate_gbl_image(gbl_zero, board="zbt1-mg21")

        gbl_no_app = build_synthetic_gbl(prog_addr=0x00004000, prog_data=b"\x55" * 64)
        with self.assertRaisesRegex(
            efr32_flash.GblValidationError, "GBL_TAG_APPLICATION missing"
        ):
            efr32_flash.validate_gbl_image(gbl_no_app, board="zbt1-mg21")

    def test_valid_zbt1_mg21_gbl_with_expected_product_id_override(self) -> None:
        pid = bytes(range(16))
        gbl = build_synthetic_gbl(prog_addr=0x00004000, prog_data=b"\x55" * 1024, product_id=pid)
        res = efr32_flash.validate_gbl_image(gbl, board="zbt1-mg21", expected_product_id=pid)
        self.assertEqual(res.board, "zbt1-mg21")
        self.assertEqual(res.min_addr, 0x00004000)
        self.assertEqual(res.max_addr, 0x00004400)
        self.assertEqual(res.total_bytes, len(gbl))
        self.assertIsNotNone(res.app_info)
        assert res.app_info is not None
        self.assertEqual(res.app_info.product_id, pid)

    def test_valid_zbt2_mg24_gbl(self) -> None:
        gbl = build_synthetic_gbl(prog_addr=0x08006000, prog_data=b"\x33" * 2048)
        res = efr32_flash.validate_gbl_image(gbl, board="zbt2-mg24")
        self.assertEqual(res.board, "zbt2-mg24")
        self.assertEqual(res.min_addr, 0x08006000)
        self.assertEqual(res.max_addr, 0x08006800)

    def test_valid_lz4_program_tag(self) -> None:
        # Valid LZ4 single-literal block: token 0x40 (4 literals, 0 match) + 4 bytes.
        lz4_block = bytes([0x40, 0x11, 0x22, 0x33, 0x44])
        gbl = build_synthetic_gbl(
            prog_addr=0x00004000,
            prog_data=lz4_block,
            prog_tag=efr32_flash.GBL_TAG_PROG_LZ4,
            product_id=ZBT1_PRODUCT_ID,
        )
        res = efr32_flash.validate_gbl_image(gbl, board="zbt1-mg21")
        self.assertEqual(res.min_addr, 0x00004000)
        self.assertEqual(res.max_addr, 0x00004005)

    def test_reject_corrupt_crc32(self) -> None:
        gbl = build_synthetic_gbl(prog_addr=0x00004000, corrupt_crc=True)
        with self.assertRaisesRegex(efr32_flash.GblValidationError, "CRC-32 mismatch"):
            efr32_flash.validate_gbl_image(gbl, board="zbt1-mg21")

    def test_reject_bad_magic(self) -> None:
        gbl = build_synthetic_gbl(prog_addr=0x00004000, header_tag=0xDEADBEEF)
        with self.assertRaisesRegex(efr32_flash.GblValidationError, "Invalid GBL3 magic"):
            efr32_flash.validate_gbl_image(gbl, board="zbt1-mg21")

    def test_reject_mg24_image_on_zbt1(self) -> None:
        gbl = build_synthetic_gbl(prog_addr=0x08006000)
        with self.assertRaisesRegex(efr32_flash.GblValidationError, "Board mismatch"):
            efr32_flash.validate_gbl_image(gbl, board="zbt1-mg21")

    def test_reject_mg21_image_on_zbt2_mg24(self) -> None:
        gbl = build_synthetic_gbl(prog_addr=0x00004000)
        with self.assertRaisesRegex(efr32_flash.GblValidationError, "Board mismatch"):
            efr32_flash.validate_gbl_image(gbl, board="zbt2-mg24")

    def test_reject_zbt1_bootloader_region_overlap(self) -> None:
        gbl = build_synthetic_gbl(prog_addr=0x00003FC0, prog_data=b"\x00" * 128)
        with self.assertRaisesRegex(
            efr32_flash.GblValidationError, "Bootloader-region overlap"
        ):
            efr32_flash.validate_gbl_image(gbl, board="zbt1-mg21")

    def test_reject_zbt2_bootloader_region_overlap(self) -> None:
        gbl = build_synthetic_gbl(prog_addr=0x08005000, prog_data=b"\x00" * 128)
        with self.assertRaisesRegex(
            efr32_flash.GblValidationError, "Bootloader-region overlap"
        ):
            efr32_flash.validate_gbl_image(gbl, board="zbt2-mg24")

    def test_reject_zbt1_nvm3_region_overlap(self) -> None:
        # Exact boundary 0x00076000 is allowed; crossing into NVM3 (>= 0x00076000) is blocked.
        gbl_ok = build_synthetic_gbl(
            prog_addr=0x00075FC0,
            prog_data=b"\xFF" * 64,
            product_id=ZBT1_PRODUCT_ID,
        )
        res = efr32_flash.validate_gbl_image(gbl_ok, board="zbt1-mg21")
        self.assertEqual(res.max_addr, 0x00076000)

        gbl_bad = build_synthetic_gbl(
            prog_addr=0x00075FE0,
            prog_data=b"\xFF" * 64,
            product_id=ZBT1_PRODUCT_ID,
        )
        with self.assertRaisesRegex(
            efr32_flash.GblValidationError, "NVM3/flash-end overlap"
        ):
            efr32_flash.validate_gbl_image(gbl_bad, board="zbt1-mg21")

    def test_reject_zbt2_nvm3_region_overlap(self) -> None:
        # Exact boundary 0x0816E000 is allowed; crossing into NVM3 (>= 0x0816E000) is blocked.
        gbl_ok = build_synthetic_gbl(prog_addr=0x0816DFC0, prog_data=b"\xFF" * 64)
        res = efr32_flash.validate_gbl_image(gbl_ok, board="zbt2-mg24")
        self.assertEqual(res.max_addr, 0x0816E000)

        gbl_bad = build_synthetic_gbl(prog_addr=0x0816DFE0, prog_data=b"\xFF" * 64)
        with self.assertRaisesRegex(
            efr32_flash.GblValidationError, "NVM3/flash-end overlap"
        ):
            efr32_flash.validate_gbl_image(gbl_bad, board="zbt2-mg24")

    def test_reject_truncated_tlv_payload(self) -> None:
        gbl = build_synthetic_gbl(prog_addr=0x00004000, prog_data=b"\x11" * 64)
        truncated = gbl[:-20]
        with self.assertRaisesRegex(efr32_flash.GblValidationError, "Truncated TLV"):
            efr32_flash.validate_gbl_image(truncated, board="zbt1-mg21")

    def test_reject_truncated_tlv_header(self) -> None:
        gbl = build_synthetic_gbl(prog_addr=0x00004000, omit_end_tag=True)
        with self.assertRaisesRegex(efr32_flash.GblValidationError, "Truncated TLV header"):
            efr32_flash.validate_gbl_image(gbl + b"\xFC\x04\x04", board="zbt1-mg21")

    def test_reject_missing_end_tag(self) -> None:
        gbl = build_synthetic_gbl(prog_addr=0x00004000, omit_end_tag=True)
        with self.assertRaisesRegex(efr32_flash.GblValidationError, "Missing trailing GBL_TAG_END"):
            efr32_flash.validate_gbl_image(gbl, board="zbt1-mg21")

    def test_reject_trailing_bytes_after_end_tag(self) -> None:
        gbl = build_synthetic_gbl(prog_addr=0x00004000, trailing_bytes=b"\x00\x01")
        with self.assertRaisesRegex(efr32_flash.GblValidationError, "trailing bytes"):
            efr32_flash.validate_gbl_image(gbl, board="zbt1-mg21")

    def test_reject_bootloader_upgrade_tag(self) -> None:
        gbl = build_synthetic_gbl(
            prog_addr=0x00004000,
            extra_tags=[(efr32_flash.GBL_TAG_BOOTLOADER, b"\x00" * 16)],
        )
        with self.assertRaisesRegex(efr32_flash.GblValidationError, "GBL_TAG_BOOTLOADER"):
            efr32_flash.validate_gbl_image(gbl, board="zbt1-mg21")

    def test_reject_product_id_mismatch(self) -> None:
        gbl = build_synthetic_gbl(prog_addr=0x00004000, product_id=b"\x01" * 16)
        with self.assertRaisesRegex(
            efr32_flash.GblValidationError, "SL_APPLICATION_PRODUCT_ID mismatch"
        ):
            efr32_flash.validate_gbl_image(
                gbl, board="zbt1-mg21", expected_product_id=b"\x02" * 16
            )

    def test_reject_bad_gbl_version(self) -> None:
        gbl = build_synthetic_gbl(prog_addr=0x00004000, gbl_version=0x02000000)
        with self.assertRaisesRegex(
            efr32_flash.GblValidationError, "Unsupported GBL3 version"
        ):
            efr32_flash.validate_gbl_image(gbl, board="zbt1-mg21")

    def test_reject_encrypted_gbl3(self) -> None:
        gbl = build_synthetic_gbl(prog_addr=0x00004000, gbl_type=0x00000001)
        with self.assertRaisesRegex(
            efr32_flash.GblValidationError, "Encrypted GBL3"
        ):
            efr32_flash.validate_gbl_image(gbl, board="zbt1-mg21")

    def test_reject_lzma_program_tag(self) -> None:
        gbl = build_synthetic_gbl(
            prog_addr=0x00004000,
            prog_data=b"\x5D\x00\x00\x80\x00",
            prog_tag=efr32_flash.GBL_TAG_PROG_LZMA,
        )
        with self.assertRaisesRegex(
            efr32_flash.GblValidationError, "GBL_TAG_PROG_LZMA"
        ):
            efr32_flash.validate_gbl_image(gbl, board="zbt1-mg21")

    def test_reject_unverified_lz4_program_tag(self) -> None:
        # Invalid LZ4 stream: token claims 14 literals but only 2 bytes follow.
        bad_lz4 = bytes([0xE0, 0x11, 0x22])
        gbl = build_synthetic_gbl(
            prog_addr=0x00004000,
            prog_data=bad_lz4,
            prog_tag=efr32_flash.GBL_TAG_PROG_LZ4,
        )
        with self.assertRaisesRegex(
            efr32_flash.GblValidationError, "Unverified GBL_TAG_PROG_LZ4"
        ):
            efr32_flash.validate_gbl_image(gbl, board="zbt1-mg21")

    def test_reject_unknown_tlv_tag(self) -> None:
        gbl = build_synthetic_gbl(
            prog_addr=0x00004000,
            extra_tags=[(0x12345678, b"\x00\x01\x02\x03")],
        )
        with self.assertRaisesRegex(
            efr32_flash.GblValidationError, "Unknown GBL3 TLV tag"
        ):
            efr32_flash.validate_gbl_image(gbl, board="zbt1-mg21")

    def test_reject_zero_byte_program_tag(self) -> None:
        gbl = build_synthetic_gbl(prog_addr=0x00004000, prog_data=b"")
        with self.assertRaisesRegex(
            efr32_flash.GblValidationError, "Empty \\(0-byte\\) program tag"
        ):
            efr32_flash.validate_gbl_image(gbl, board="zbt1-mg21")

    def test_reject_duplicate_application_tag(self) -> None:
        dup_app = struct.pack("<III", 0x00000001, 0x00020000, 0x00000000) + (b"\x02" * 16)
        gbl = build_synthetic_gbl(
            prog_addr=0x00004000,
            product_id=b"\x01" * 16,
            extra_tags=[(efr32_flash.GBL_TAG_APPLICATION, dup_app)],
        )
        with self.assertRaisesRegex(
            efr32_flash.GblValidationError, "Duplicate GBL_TAG_APPLICATION tag"
        ):
            efr32_flash.validate_gbl_image(gbl, board="zbt1-mg21")


class TestZnpAndXmodem(unittest.TestCase):
    def test_znp_sys_reset_bootloader_frame_and_fcs(self) -> None:
        frame = efr32_flash.build_znp_bootloader_reset_frame()
        self.assertEqual(frame, bytes([0xFE, 0x01, 0x41, 0x00, 0x02, 0x42]))
        self.assertEqual(efr32_flash.znp_fcs(bytes([0x01, 0x41, 0x00, 0x02])), 0x42)

    def test_crc16_xmodem_standard_vector(self) -> None:
        self.assertEqual(efr32_flash.crc16_xmodem(b"123456789"), 0x31C3)

    def test_xmodem_packet_padding_and_crc(self) -> None:
        self.assertEqual(efr32_flash.XMODEM_PAD, 0xFF)
        pkt = efr32_flash.build_xmodem_packet(1, b"HELLO")
        self.assertEqual(len(pkt), 133)
        self.assertEqual(pkt[0], efr32_flash.XMODEM_SOH)
        self.assertEqual(pkt[1], 1)
        self.assertEqual(pkt[2], 254)
        self.assertEqual(pkt[3:8], b"HELLO")
        self.assertEqual(pkt[8:131], b"\xFF" * 123)
        expected_crc = efr32_flash.crc16_xmodem(pkt[3:131])
        self.assertEqual(struct.unpack(">H", pkt[131:133])[0], expected_crc)

    def test_xmodem_send_with_nak_retry_and_eot(self) -> None:
        payload = b"\xAB" * 200  # 2 XMODEM blocks
        # 'C', NAK on block 1, ACK on retry block 1, ACK on block 2, ACK on EOT.
        rx = bytes([
            efr32_flash.XMODEM_CRC_REQ,
            efr32_flash.XMODEM_NAK,
            efr32_flash.XMODEM_ACK,
            efr32_flash.XMODEM_ACK,
            efr32_flash.XMODEM_ACK,
        ])
        stream = FakeSerialStream(rx)
        blocks = efr32_flash.xmodem_send(stream, payload, timeout_s=1.0)
        self.assertEqual(blocks, 2)
        # 3 packets sent (block 1 twice + block 2 once) + 1 EOT byte.
        self.assertEqual(len(stream.tx), 3 * 133 + 1)
        self.assertEqual(stream.tx[-1], efr32_flash.XMODEM_EOT)

    def test_xmodem_drains_stray_c_bytes_without_retransmit(self) -> None:
        payload = b"\x5A" * 200  # 2 XMODEM blocks
        # Initial 'C' + 2 duplicate stray 'C's before block 1 ACK, then block 2 ACK, then EOT ACK.
        rx = bytes([
            efr32_flash.XMODEM_CRC_REQ,
            efr32_flash.XMODEM_CRC_REQ,
            efr32_flash.XMODEM_CRC_REQ,
            efr32_flash.XMODEM_ACK,
            efr32_flash.XMODEM_ACK,
            efr32_flash.XMODEM_ACK,
        ])
        stream = FakeSerialStream(rx)
        blocks = efr32_flash.xmodem_send(stream, payload, timeout_s=1.0)
        self.assertEqual(blocks, 2)
        # Exactly 2 packets sent (no spurious retry on stray 'C') + 1 EOT byte.
        self.assertEqual(len(stream.tx), 2 * 133 + 1)

    def test_probe_bootloader_prompt(self) -> None:
        stream = FakeSerialStream(b"\r\nGecko Bootloader v2.04.03\r\n1. upload gbl\r\nBL > ")
        found, banner = efr32_flash.probe_bootloader_prompt(stream, timeout_s=0.5)
        self.assertTrue(found)
        self.assertIn(b"BL >", banner)
        self.assertEqual(bytes(stream.tx), b"\n")

    def test_probe_bootloader_prompt_retries_single_lf_at_interval(self) -> None:
        self.assertEqual(efr32_flash.BOOTLOADER_PROBE_INTERVAL_S, 0.4)

        class SlowBootloaderStream:
            def __init__(self) -> None:
                self.writes: list[bytes] = []
                self._buf = bytearray()

            def write(self, data: bytes) -> int:
                self.writes.append(bytes(data))
                if len(self.writes) == 3:
                    self._buf.extend(b"Gecko Bootloader\r\nBL > ")
                return len(data)

            def flush(self) -> None:
                pass

            def read(self, size: int = 1) -> bytes:
                if not self._buf:
                    return b""
                out = bytes(self._buf[:size])
                del self._buf[:size]
                return out

        stream = SlowBootloaderStream()
        found, banner = efr32_flash.probe_bootloader_prompt(
            stream, timeout_s=0.5, probe_interval_s=0.05
        )
        self.assertTrue(found)
        self.assertIn(b"BL >", banner)
        self.assertEqual(stream.writes, [b"\n", b"\n", b"\n"])

    def test_delegate_universal_silabs_flasher_passes_allow_cross_flashing(self) -> None:
        fake_proc = types.SimpleNamespace(returncode=0)
        with (
            mock.patch.object(
                efr32_flash.shutil, "which", return_value="/usr/bin/universal-silabs-flasher"
            ),
            mock.patch.object(
                efr32_flash.subprocess, "run", return_value=fake_proc
            ) as mock_run,
        ):
            rc = efr32_flash.delegate_universal_silabs_flasher(
                "/dev/ttyUSB0", Path("/tmp/test.gbl"), enter_bootloader_only=False
            )
        self.assertEqual(rc, 0)
        mock_run.assert_called_once_with(
            [
                "/usr/bin/universal-silabs-flasher",
                "--device",
                "/dev/ttyUSB0",
                "flash",
                "--allow-cross-flashing",
                "--firmware",
                str(Path("/tmp/test.gbl")),
            ],
            check=False,
        )

    def test_read_until_token_uses_in_waiting_without_overreading(self) -> None:
        class WaitingStream:
            def __init__(self, chunks: list[bytes]) -> None:
                self._chunks = list(chunks)
                self.read_sizes: list[int] = []

            @property
            def in_waiting(self) -> int:
                return len(self._chunks[0]) if self._chunks else 0

            def read(self, size: int = 1) -> bytes:
                self.read_sizes.append(size)
                if not self._chunks:
                    return b""
                chunk = self._chunks[0]
                out = chunk[:size]
                rest = chunk[size:]
                if rest:
                    self._chunks[0] = rest
                else:
                    self._chunks.pop(0)
                return out

        stream = WaitingStream([b"1. upload\r\n", b"BL > "])
        ok, data = efr32_flash._read_until_token(stream, b"BL >", timeout_s=0.5)
        self.assertTrue(ok)
        self.assertEqual(data, b"1. upload\r\nBL > ")
        self.assertEqual(stream.read_sizes, [11, 5])

        empty_stream = WaitingStream([])
        ok_empty, _ = efr32_flash._read_until_token(empty_stream, b"BL >", timeout_s=0.05)
        self.assertFalse(ok_empty)
        self.assertTrue(empty_stream.read_sizes)
        self.assertTrue(all(sz == 1 for sz in empty_stream.read_sizes))


class TestCliCheckOnly(unittest.TestCase):
    def test_cli_check_only_accepts_valid_and_blocks_wrong_board(self) -> None:
        gbl = build_synthetic_gbl(
            prog_addr=0x00004000,
            prog_data=b"\x77" * 256,
            product_id=ZBT1_PRODUCT_ID,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            gbl_path = Path(tmpdir) / "zbt1_test.gbl"
            gbl_path.write_bytes(gbl)

            rc_ok = efr32_flash.main(
                ["--board", "zbt1-mg21", "--gbl", str(gbl_path), "--check-only"]
            )
            self.assertEqual(rc_ok, 0)

            rc_bad = efr32_flash.main(
                ["--board", "zbt2-mg24", "--gbl", str(gbl_path), "--check-only"]
            )
            self.assertEqual(rc_bad, 1)

    def test_cli_check_only_expected_product_id_override(self) -> None:
        custom_pid = bytes.fromhex("11223344556677889900aabbccddeeff")
        gbl = build_synthetic_gbl(
            prog_addr=0x00004000,
            prog_data=b"\x77" * 256,
            product_id=custom_pid,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            gbl_path = Path(tmpdir) / "zbt1_custom_pid.gbl"
            gbl_path.write_bytes(gbl)

            rc_default_reject = efr32_flash.main(
                ["--board", "zbt1-mg21", "--gbl", str(gbl_path), "--check-only"]
            )
            self.assertEqual(rc_default_reject, 1)

            rc_override_ok = efr32_flash.main(
                [
                    "--board",
                    "zbt1-mg21",
                    "--gbl",
                    str(gbl_path),
                    "--check-only",
                    "--expected-product-id",
                    custom_pid.hex(),
                ]
            )
            self.assertEqual(rc_override_ok, 0)

    def test_cli_rejects_enter_bootloader_only_with_silabs_flasher(self) -> None:
        with self.assertRaises(SystemExit) as cm:
            efr32_flash.main(
                [
                    "--board",
                    "zbt1-mg21",
                    "--port",
                    "COM99",
                    "--enter-bootloader-only",
                    "--entry-mode",
                    "silabs-flasher",
                ]
            )
        self.assertNotEqual(cm.exception.code, 0)

    def test_cli_rejects_invalid_hex_product_id_cleanly(self) -> None:
        for bad_pid in ("not-hex!!", "deadbeef"):
            with self.subTest(bad_pid=bad_pid):
                with self.assertRaises(SystemExit) as cm:
                    efr32_flash.main(
                        [
                            "--board",
                            "zbt1-mg21",
                            "--check-only",
                            "--expected-product-id",
                            bad_pid,
                        ]
                    )
                self.assertEqual(cm.exception.code, 2)


REAL_ZBT1_GBL_PATH = (
    Path(__file__).resolve().parent.parent
    / "firmware"
    / "efr32-zigbee-ncp"
    / "dist"
    / "zigbee_ncp_zbt1_mg21.gbl"
)


class VirtualZbt1Device:
    """Pure-Python stateful ZBT-1 CP2102N + Gecko Bootloader v2.04.03 simulator.

    Models:
      - APP mode: listens for ZNP SYS_RESET_REQ Type=0x02 (FE 01 41 00 02 42)
        at 115200 baud with RTS/CTS, then reboots into Gecko Bootloader menu.
      - BOOTLOADER_MENU mode: responds to newline probes with the Gecko
        Bootloader v2.04.03 menu and 'BL > ', enters XMODEM-CRC on '1', and
        boots the uploaded application on '2'.
      - XMODEM_RX mode: emits 'C', validates 133-byte XMODEM-CRC packets
        (SOH, blk, ~blk, CRC-16/XMODEM), supports deterministic NAK retry
        injection, consecutive-NAK fault injection, CAN abort injection, and
        EOT completion.
    """

    BANNER = b"Gecko Bootloader v2.04.03\r\n1. upload gbl\r\n2. run\r\nBL > "

    def __init__(
        self,
        *,
        initial_mode: str = "APP",
        inject_nak_once_blocks: set[int] | None = None,
        always_nak_block: int | None = None,
        can_on_block: int | None = None,
        return_to_bl_after_run: bool = False,
    ) -> None:
        self.mode = initial_mode
        self.inject_nak_once_blocks = set(inject_nak_once_blocks or ())
        self.always_nak_block = always_nak_block
        self.can_on_block = can_on_block
        self.return_to_bl_after_run = return_to_bl_after_run

        self.opened_sessions: list[dict[str, object]] = []
        self.znp_reset_frames_seen: list[bytes] = []
        self.menu_choices_seen: list[bytes] = []
        self.booted_app = False
        self.eot_received = False

        self.nak_injected_packets: dict[int, bytes] = {}
        self.retransmitted_packets: dict[int, bytes] = {}
        self.consecutive_naks_sent = 0
        self.can_sent = False
        self.received_payload = bytearray()
        self.blocks_acked = 0
        self.protocol_errors: list[str] = []

        self._tx_to_host = bytearray()
        self._app_rx_buf = bytearray()
        self._xmodem_pkt_buf = bytearray()
        self._expected_block_index = 1

    def make_serial_module(self) -> types.SimpleNamespace:
        """Return a drop-in mock `serial` module bound to this virtual device."""
        device = self

        class MockSerial:
            def __init__(
                self,
                port: str,
                baudrate: int = 115200,
                timeout: float | None = None,
                rtscts: bool = False,
                xonxoff: bool = False,
            ) -> None:
                self.port = port
                self.baudrate = baudrate
                self.timeout = timeout
                self.rtscts = rtscts
                self.xonxoff = xonxoff
                self._rts = False
                self.is_open = True
                self._session: dict[str, object] = {
                    "port": port,
                    "baudrate": baudrate,
                    "timeout": timeout,
                    "rtscts": rtscts,
                    "xonxoff": xonxoff,
                    "rts": self._rts,
                    "mode_at_open": device.mode,
                }
                device.opened_sessions.append(self._session)

            @property
            def rts(self) -> bool:
                return self._rts

            @rts.setter
            def rts(self, value: bool) -> None:
                self._rts = bool(value)
                self._session["rts"] = self._rts

            def __enter__(self) -> "MockSerial":
                return self

            def __exit__(self, exc_type, exc, tb) -> bool:
                self.close()
                return False

            def close(self) -> None:
                self.is_open = False

            def reset_input_buffer(self) -> None:
                device._tx_to_host.clear()

            def flush(self) -> None:
                pass

            def read(self, size: int = 1) -> bytes:
                if not device._tx_to_host:
                    return b""
                n = min(size, len(device._tx_to_host))
                out = bytes(device._tx_to_host[:n])
                del device._tx_to_host[:n]
                return out

            def write(self, data: bytes) -> int:
                raw = bytes(data)
                device._on_host_write(raw)
                return len(raw)

        return types.SimpleNamespace(Serial=MockSerial)

    def _on_host_write(self, data: bytes) -> None:
        if self.mode == "APP":
            self._app_rx_buf.extend(data)
            reset_frame = efr32_flash.build_znp_bootloader_reset_frame()
            idx = self._app_rx_buf.find(reset_frame)
            if idx != -1:
                self.znp_reset_frames_seen.append(
                    bytes(self._app_rx_buf[idx : idx + len(reset_frame)])
                )
                self._app_rx_buf.clear()
                self.mode = "BOOTLOADER_MENU"
            return

        if self.mode == "BOOTLOADER_MENU":
            if b"\r" in data or b"\n" in data:
                self._tx_to_host.extend(self.BANNER)
            if b"1" in data:
                self.menu_choices_seen.append(b"1")
                self.mode = "XMODEM_RX"
                self._xmodem_pkt_buf.clear()
                self._expected_block_index = 1
                self.received_payload.clear()
                self.blocks_acked = 0
                self._tx_to_host.append(efr32_flash.XMODEM_CRC_REQ)
            elif b"2" in data:
                self.menu_choices_seen.append(b"2")
                if self.return_to_bl_after_run:
                    self.mode = "BOOTLOADER_MENU"
                    self._tx_to_host.extend(self.BANNER)
                else:
                    self.booted_app = True
                    self.mode = "APP_RUNNING"
            return

        if self.mode == "XMODEM_RX":
            if not self._xmodem_pkt_buf and data == bytes([efr32_flash.XMODEM_EOT]):
                self.eot_received = True
                self.mode = "BOOTLOADER_MENU"
                self._tx_to_host.append(efr32_flash.XMODEM_ACK)
                self._tx_to_host.extend(b"\r\nSerial upload complete\r\nBL > ")
                return

            self._xmodem_pkt_buf.extend(data)
            while len(self._xmodem_pkt_buf) >= 133:
                pkt = bytes(self._xmodem_pkt_buf[:133])
                del self._xmodem_pkt_buf[:133]
                self._process_xmodem_packet(pkt)

    def _process_xmodem_packet(self, pkt: bytes) -> None:
        blk_idx = self._expected_block_index
        expected_seq = blk_idx & 0xFF
        expected_inv = (255 - expected_seq) & 0xFF

        if pkt[0] != efr32_flash.XMODEM_SOH:
            self.protocol_errors.append(f"block {blk_idx}: bad SOH 0x{pkt[0]:02X}")
            self._tx_to_host.append(efr32_flash.XMODEM_NAK)
            return

        if pkt[1] != expected_seq or pkt[2] != expected_inv:
            self.protocol_errors.append(
                f"block {blk_idx}: seq mismatch got ({pkt[1]}, {pkt[2]}), "
                f"expected ({expected_seq}, {expected_inv})"
            )
            self._tx_to_host.append(efr32_flash.XMODEM_NAK)
            return

        payload = pkt[3:131]
        wire_crc = struct.unpack(">H", pkt[131:133])[0]
        calc_crc = efr32_flash.crc16_xmodem(payload)
        if wire_crc != calc_crc:
            self.protocol_errors.append(
                f"block {blk_idx}: CRC mismatch wire=0x{wire_crc:04X} calc=0x{calc_crc:04X}"
            )
            self._tx_to_host.append(efr32_flash.XMODEM_NAK)
            return

        if self.can_on_block == blk_idx:
            self.can_sent = True
            self.mode = "BOOTLOADER_MENU"
            self._tx_to_host.append(efr32_flash.XMODEM_CAN)
            return

        if self.always_nak_block == blk_idx:
            self.consecutive_naks_sent += 1
            self._tx_to_host.append(efr32_flash.XMODEM_NAK)
            return

        if blk_idx in self.inject_nak_once_blocks and blk_idx not in self.nak_injected_packets:
            self.nak_injected_packets[blk_idx] = pkt
            self._tx_to_host.append(efr32_flash.XMODEM_NAK)
            return

        if blk_idx in self.nak_injected_packets:
            self.retransmitted_packets[blk_idx] = pkt

        self.received_payload.extend(payload)
        self.blocks_acked += 1
        self._expected_block_index += 1
        self._tx_to_host.append(efr32_flash.XMODEM_ACK)


class TestVirtualZbt1GeckoBootloader(unittest.TestCase):
    @staticmethod
    def _load_large_zbt1_gbl() -> tuple[bytes, bool]:
        """Use the real dist MG21 GBL3 image if present with matching ZBT-1 product_id, else synthesize a 20 KiB GBL3."""
        if REAL_ZBT1_GBL_PATH.is_file():
            raw = REAL_ZBT1_GBL_PATH.read_bytes()
            try:
                efr32_flash.validate_gbl_image(raw, board="zbt1-mg21")
                return raw, True
            except efr32_flash.GblValidationError:
                pass
        # Deterministic pseudo-random payload > 16 KiB (> 128 XMODEM blocks) so
        # blocks #1, #17, and #100 are all exercised even without a matching dist/.
        prog = bytes(((i * 73 + 19) & 0xFF) for i in range(20 * 1024 + 37))
        return (
            build_synthetic_gbl(
                prog_addr=0x00004000,
                prog_data=prog,
                product_id=ZBT1_PRODUCT_ID,
            ),
            False,
        )

    def test_end_to_end_znp_entry_and_xmodem_with_nak_retries(self) -> None:
        gbl_bytes, is_real_gbl = self._load_large_zbt1_gbl()
        nak_blocks = {1, 17, 100}
        expected_blocks = (
            len(gbl_bytes) + efr32_flash.XMODEM_BLOCK_SIZE - 1
        ) // efr32_flash.XMODEM_BLOCK_SIZE
        self.assertGreaterEqual(expected_blocks, 100)

        device = VirtualZbt1Device(
            initial_mode="APP",
            inject_nak_once_blocks=nak_blocks,
        )
        fake_serial = device.make_serial_module()

        with tempfile.TemporaryDirectory() as tmpdir:
            gbl_path = Path(tmpdir) / "zigbee_ncp_zbt1_mg21.gbl"
            gbl_path.write_bytes(gbl_bytes)

            with (
                mock.patch.object(efr32_flash, "_import_pyserial", return_value=fake_serial),
                mock.patch.object(efr32_flash, "RUN_APPLICATION_DELAY_S", 0.05),
            ):
                rc = efr32_flash.main(
                    [
                        "--board",
                        "zbt1-mg21",
                        "--port",
                        "VIRTUAL_ZBT1_CP2102N",
                        "--gbl",
                        str(gbl_path),
                        "--entry-mode",
                        "znp",
                    ]
                )

        self.assertEqual(rc, 0)
        self.assertEqual(device.protocol_errors, [])

        # 1. Verified exact ZNP SYS_RESET_REQ Type=0x02 frame at app baud (115200, RTS/CTS),
        # and verified every bootloader session sets rtscts=False, xonxoff=False, rts=True.
        self.assertEqual(
            device.znp_reset_frames_seen,
            [bytes([0xFE, 0x01, 0x41, 0x00, 0x02, 0x42])],
        )
        self.assertEqual(device.opened_sessions[0]["baudrate"], 115200)
        self.assertIs(device.opened_sessions[0]["rtscts"], True)
        self.assertEqual(device.opened_sessions[0]["mode_at_open"], "APP")
        bl_sessions = device.opened_sessions[1:]
        self.assertGreaterEqual(len(bl_sessions), 2)
        for sess in bl_sessions:
            self.assertIs(sess["rtscts"], False)
            self.assertIs(sess["xonxoff"], False)
            self.assertIs(sess["rts"], True)

        # 2. Verified Gecko Bootloader menu '1' (upload gbl) -> XMODEM -> EOT -> '2' (run).
        self.assertEqual(device.menu_choices_seen, [b"1", b"2"])
        self.assertTrue(device.eot_received)
        self.assertTrue(device.booted_app)
        self.assertEqual(device.mode, "APP_RUNNING")
        self.assertEqual(device.blocks_acked, expected_blocks)

        # 3. Verified all 3 simulated NAK retries (blocks #1, #17, #100) retransmitted identically.
        self.assertEqual(set(device.nak_injected_packets.keys()), nak_blocks)
        self.assertEqual(set(device.retransmitted_packets.keys()), nak_blocks)
        for blk in nak_blocks:
            self.assertEqual(
                device.retransmitted_packets[blk],
                device.nak_injected_packets[blk],
                f"Block #{blk} retransmission did not match original packet byte-for-byte",
            )

        # 4. Verified 100% byte-for-byte parity of received GBL3 image + clean 0xFF padding.
        received = bytes(device.received_payload)
        self.assertEqual(len(received), expected_blocks * efr32_flash.XMODEM_BLOCK_SIZE)
        self.assertEqual(received[: len(gbl_bytes)], gbl_bytes)
        pad_tail = received[len(gbl_bytes) :]
        self.assertEqual(pad_tail, bytes([efr32_flash.XMODEM_PAD]) * len(pad_tail))

        # Re-validate the received GBL3 payload through the real validator.
        res = efr32_flash.validate_gbl_image(received[: len(gbl_bytes)], board="zbt1-mg21")
        self.assertEqual(res.total_bytes, len(gbl_bytes))
        self.assertEqual(res.min_addr, 0x00004000)
        if is_real_gbl:
            self.assertLessEqual(res.max_addr, 0x00076000)

    def test_post_run_boot_verification_raises_when_bl_prompt_reappears(self) -> None:
        self.assertEqual(efr32_flash.RUN_APPLICATION_DELAY_S, 2.0)
        gbl = build_synthetic_gbl(
            prog_addr=0x00004000,
            prog_data=b"\xAA" * 256,
            product_id=ZBT1_PRODUCT_ID,
        )
        device = VirtualZbt1Device(
            initial_mode="BOOTLOADER_MENU",
            return_to_bl_after_run=True,
        )
        fake_serial = device.make_serial_module()
        profile = efr32_flash.BOARD_PROFILES["zbt1-mg21"]

        with mock.patch.object(efr32_flash, "_import_pyserial", return_value=fake_serial):
            with self.assertRaisesRegex(
                efr32_flash.FlashError,
                "Bootloader returned to 'BL >' after 'run': image rejected or early crash",
            ):
                efr32_flash.flash_via_gecko_bootloader("VIRTUAL_ZBT1", gbl, profile)

        self.assertEqual(device.menu_choices_seen, [b"1", b"2"])
        self.assertFalse(device.booted_app)
        self.assertIs(device.opened_sessions[0]["rtscts"], False)
        self.assertIs(device.opened_sessions[0]["xonxoff"], False)
        self.assertIs(device.opened_sessions[0]["rts"], True)

    def test_main_bootloader_probe_sets_cp2102n_flow_control(self) -> None:
        device = VirtualZbt1Device(initial_mode="BOOTLOADER_MENU")
        fake_serial = device.make_serial_module()

        with mock.patch.object(efr32_flash, "_import_pyserial", return_value=fake_serial):
            rc = efr32_flash.main(
                [
                    "--board",
                    "zbt1-mg21",
                    "--port",
                    "VIRTUAL_ZBT1",
                    "--enter-bootloader-only",
                    "--entry-mode",
                    "bootloader",
                ]
            )

        self.assertEqual(rc, 0)
        self.assertEqual(len(device.opened_sessions), 1)
        self.assertIs(device.opened_sessions[0]["rtscts"], False)
        self.assertIs(device.opened_sessions[0]["xonxoff"], False)
        self.assertIs(device.opened_sessions[0]["rts"], True)

    def test_xmodem_aborts_on_10_consecutive_naks_without_hanging(self) -> None:
        gbl = build_synthetic_gbl(prog_addr=0x00004000, prog_data=b"\xCC" * 512)
        device = VirtualZbt1Device(
            initial_mode="BOOTLOADER_MENU",
            always_nak_block=2,
        )
        fake_serial = device.make_serial_module()

        t0 = time.monotonic()
        with fake_serial.Serial("VIRTUAL_ZBT1", baudrate=115200, timeout=0.1) as ser:
            found, _ = efr32_flash.probe_bootloader_prompt(ser, timeout_s=1.0)
            self.assertTrue(found)
            ser.write(b"1")
            with self.assertRaisesRegex(efr32_flash.FlashError, "failed after 10 retries"):
                efr32_flash.xmodem_send(ser, gbl, timeout_s=1.0, max_retries=10)
        elapsed = time.monotonic() - t0

        self.assertEqual(device.consecutive_naks_sent, 10)
        self.assertLess(elapsed, 2.0)

    def test_xmodem_aborts_immediately_on_can_without_hanging(self) -> None:
        gbl = build_synthetic_gbl(prog_addr=0x00004000, prog_data=b"\xDD" * 512)
        device = VirtualZbt1Device(
            initial_mode="BOOTLOADER_MENU",
            can_on_block=3,
        )
        fake_serial = device.make_serial_module()
        profile = efr32_flash.BOARD_PROFILES["zbt1-mg21"]

        t0 = time.monotonic()
        with mock.patch.object(efr32_flash, "_import_pyserial", return_value=fake_serial):
            with self.assertRaisesRegex(
                efr32_flash.FlashError, "Bootloader cancelled XMODEM transfer at block 3/"
            ):
                efr32_flash.flash_via_gecko_bootloader("VIRTUAL_ZBT1", gbl, profile)
        elapsed = time.monotonic() - t0

        self.assertTrue(device.can_sent)
        self.assertEqual(device.blocks_acked, 2)
        self.assertFalse(device.booted_app)
        self.assertLess(elapsed, 2.0)

    def test_xmodem_aborts_immediately_on_can_at_eot(self) -> None:
        payload = b"\xEE" * 128  # 1 XMODEM block
        # Initial 'C', ACK for block 1, then CAN on EOT.
        rx = bytes([
            efr32_flash.XMODEM_CRC_REQ,
            efr32_flash.XMODEM_ACK,
            efr32_flash.XMODEM_CAN,
        ])
        stream = FakeSerialStream(rx)
        with self.assertRaisesRegex(
            efr32_flash.FlashError, "Bootloader cancelled XMODEM transfer at EOT"
        ):
            efr32_flash.xmodem_send(stream, payload, timeout_s=1.0, max_retries=10)
        # Exactly 1 data packet (133 bytes) + 1 EOT byte (no retries after CAN).
        self.assertEqual(len(stream.tx), 133 + 1)
        self.assertEqual(stream.tx[-1], efr32_flash.XMODEM_EOT)


if __name__ == "__main__":
    unittest.main()
