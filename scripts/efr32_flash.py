#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Safe anti-bricking EFR32/ZBT-1 and ZBT-2 MG24 GBL3 flasher.

Validates Silicon Labs GBL3 firmware images before touching hardware so an
incompatible board image, corrupt CRC-32, bootloader-region write, or NVM3
overlap is hard-blocked. Supports in-band bootloader entry from running
open-znp firmware, already-in-bootloader XMODEM-CRC flashing, and
optional delegation to universal-silabs-flasher for stock EmberZNet/RCP.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import shutil
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path
from typing import BinaryIO, Sequence

# Silicon Labs GBL3 TLV tag identifiers (little-endian uint32).
GBL_TAG_HEADER_V3 = 0x03A617EB
GBL_TAG_APPLICATION = 0xF40A0AF4
GBL_TAG_BOOTLOADER = 0xF50909F5
GBL_TAG_SE_UPGRADE = 0x5EA617EB
GBL_TAG_PROG = 0xFE0101FE
GBL_TAG_ERASEPROG = 0xFD0303FD
GBL_TAG_PROG_LZ4 = 0xFD0505FD
GBL_TAG_PROG_LZMA = 0xFD0707FD
GBL_TAG_METADATA = 0xF60808F6
GBL_TAG_SIGNATURE_ECDSA_P256 = 0xF70A0AF7
GBL_TAG_CERTIFICATE_ECDSA_P256 = 0xF30B0BF3
GBL_TAG_END = 0xFC0404FC

PROG_TAGS = frozenset({
    GBL_TAG_PROG,
    GBL_TAG_ERASEPROG,
    GBL_TAG_PROG_LZ4,
    GBL_TAG_PROG_LZMA,
})

ALLOWED_NON_PROG_TAGS = frozenset({
    GBL_TAG_APPLICATION,
    GBL_TAG_METADATA,
    GBL_TAG_SIGNATURE_ECDSA_P256,
    GBL_TAG_CERTIFICATE_ECDSA_P256,
})

# ZNP framing constants.
ZNP_SOF = 0xFE
ZNP_CMD0_SYS_AREQ = 0x41
ZNP_CMD1_SYS_RESET_REQ = 0x00
ZNP_RESET_TYPE_BOOTLOADER = 0x02

# XMODEM-CRC constants.
XMODEM_SOH = 0x01
XMODEM_EOT = 0x04
XMODEM_ACK = 0x06
XMODEM_NAK = 0x15
XMODEM_CAN = 0x18
XMODEM_CRC_REQ = 0x43  # ASCII 'C'
XMODEM_PAD = 0xFF
XMODEM_BLOCK_SIZE = 128

GECKO_BOOTLOADER_BAUD = 115200
GECKO_BOOTLOADER_PROMPT = b"BL >"
BOOTLOADER_PROBE_INTERVAL_S = 0.4
RUN_APPLICATION_DELAY_S = 2.0

# SkyConnect / Home Assistant Connect ZBT-1 SL_APPLICATION_PRODUCT_ID UUID.
ZBT1_PRODUCT_ID = bytes.fromhex("e9926794bb2c4ec89f36d9c6794a81fb")


@dataclass(frozen=True)
class BoardProfile:
    """Hardware flash layout and serial defaults for a supported EFR32 board."""

    name: str
    chip: str
    usb_vid_pid: str
    flash_base: int
    app_start: int
    app_end: int
    app_baud: int
    app_rtscts: bool
    bootloader_baud: int = GECKO_BOOTLOADER_BAUD
    product_id: bytes | None = None


BOARD_PROFILES: dict[str, BoardProfile] = {
    "zbt1-mg21": BoardProfile(
        name="zbt1-mg21",
        chip="EFR32MG21A020F512IM32",
        usb_vid_pid="10c4:ea60",
        flash_base=0x00000000,
        app_start=0x00004000,
        app_end=0x00076000,
        app_baud=115200,
        app_rtscts=True,
        product_id=ZBT1_PRODUCT_ID,
    ),
    "zbt2-mg24": BoardProfile(
        name="zbt2-mg24",
        chip="EFR32MG24A420F1536IM40",
        usb_vid_pid="303a:831a",
        flash_base=0x08000000,
        app_start=0x08006000,
        app_end=0x0816E000,
        app_baud=460800,
        app_rtscts=False,
    ),
}


@dataclass(frozen=True)
class GblTag:
    """Parsed TLV tag from a GBL3 container."""

    tag_id: int
    offset: int
    length: int
    payload: bytes


@dataclass(frozen=True)
class GblAppInfo:
    """Decoded GBL_TAG_APPLICATION metadata."""

    app_type: int
    version: int
    capabilities: int
    product_id: bytes


@dataclass(frozen=True)
class GblProgramSpan:
    """Flash address range written by a program TLV tag."""

    tag_id: int
    start_addr: int
    end_addr: int
    payload_len: int


@dataclass(frozen=True)
class GblValidationResult:
    """Summary returned by validate_gbl_image on a valid GBL3 image."""

    board: str
    total_bytes: int
    gbl_version: int
    gbl_type: int
    crc32: int
    app_info: GblAppInfo | None
    program_spans: tuple[GblProgramSpan, ...]
    min_addr: int
    max_addr: int
    tag_count: int


class GblValidationError(ValueError):
    """Raised when a GBL3 image fails integrity, bounds, or board checks."""


class FlashError(RuntimeError):
    """Raised when bootloader entry or XMODEM-CRC flashing fails."""


def znp_fcs(frame_body: bytes) -> int:
    """Compute ZNP Frame Check Sequence (XOR of LEN, CMD0, CMD1, PAYLOAD)."""
    fcs = 0
    for byte in frame_body:
        fcs ^= byte
    return fcs & 0xFF


def build_znp_frame(cmd0: int, cmd1: int, payload: bytes = b"") -> bytes:
    """Build a complete ZNP UART frame: [SOF=0xFE][LEN][CMD0][CMD1][PAYLOAD][FCS]."""
    if len(payload) > 250:
        raise ValueError(f"ZNP payload too large: {len(payload)} bytes (max 250)")
    body = bytes([len(payload), cmd0 & 0xFF, cmd1 & 0xFF]) + payload
    return bytes([ZNP_SOF]) + body + bytes([znp_fcs(body)])


def build_znp_bootloader_reset_frame() -> bytes:
    """Build ZNP SYS_RESET_REQ Type=0x02 frame (FE 01 41 00 02 42)."""
    return build_znp_frame(
        ZNP_CMD0_SYS_AREQ,
        ZNP_CMD1_SYS_RESET_REQ,
        bytes([ZNP_RESET_TYPE_BOOTLOADER]),
    )


def crc16_xmodem(data: bytes) -> int:
    """Compute CRC-16/XMODEM (poly 0x1021, init 0x0000, no reflect/xorout)."""
    crc = 0x0000
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def build_xmodem_packet(block_num: int, chunk: bytes) -> bytes:
    """Construct a 133-byte XMODEM-CRC 128-byte data packet."""
    if len(chunk) > XMODEM_BLOCK_SIZE:
        raise ValueError(
            f"XMODEM chunk exceeds {XMODEM_BLOCK_SIZE} bytes: {len(chunk)}"
        )
    padded = chunk.ljust(XMODEM_BLOCK_SIZE, bytes([XMODEM_PAD]))
    blk = block_num & 0xFF
    inv_blk = (255 - blk) & 0xFF
    crc = crc16_xmodem(padded)
    return (
        bytes([XMODEM_SOH, blk, inv_blk])
        + padded
        + struct.pack(">H", crc)
    )


def _estimate_lz4_uncompressed_len(compressed: bytes) -> int | None:
    """Best-effort LZ4 block decompressed length estimation.

    Returns the exact uncompressed size if the payload parses cleanly as a
    standard LZ4 block sequence, or None if the bytes are opaque/non-LZ4.
    """
    pos = 0
    total = 0
    end = len(compressed)
    while pos < end:
        token = compressed[pos]
        pos += 1
        lit_len = (token >> 4) & 0x0F
        if lit_len == 15:
            while pos < end:
                extra = compressed[pos]
                pos += 1
                lit_len += extra
                if extra != 255:
                    break
            else:
                return None
        if pos + lit_len > end:
            return None
        pos += lit_len
        total += lit_len
        if pos == end:
            return total
        if pos + 2 > end:
            return None
        match_offset = compressed[pos] | (compressed[pos + 1] << 8)
        pos += 2
        if match_offset == 0 or match_offset > total:
            return None
        match_len = (token & 0x0F) + 4
        if (token & 0x0F) == 15:
            while pos < end:
                extra = compressed[pos]
                pos += 1
                match_len += extra
                if extra != 255:
                    break
            else:
                return None
        total += match_len
    return total


def _identify_address_board(addr: int) -> str | None:
    """Return the board name whose flash base window contains addr, if any."""
    if 0x00000000 <= addr < 0x00080000:
        return "zbt1-mg21"
    if 0x08000000 <= addr < 0x08180000:
        return "zbt2-mg24"
    return None


def _check_program_span_bounds(
    span: GblProgramSpan,
    profile: BoardProfile,
) -> None:
    """Enforce strict board-address-base, bootloader, and NVM3 boundaries."""
    addr_board = _identify_address_board(span.start_addr)
    if addr_board is not None and addr_board != profile.name:
        other = BOARD_PROFILES[addr_board]
        raise GblValidationError(
            f"Board mismatch: GBL targets {other.chip} flash region "
            f"(0x{span.start_addr:08X}) but --board is '{profile.name}' "
            f"({profile.chip}, allowed 0x{profile.app_start:08X}..0x{profile.app_end:08X})"
        )

    if span.start_addr < profile.app_start:
        raise GblValidationError(
            f"Bootloader-region overlap blocked for '{profile.name}': "
            f"program start 0x{span.start_addr:08X} < 0x{profile.app_start:08X}"
        )

    if span.end_addr > profile.app_end:
        raise GblValidationError(
            f"NVM3/flash-end overlap blocked for '{profile.name}': "
            f"program end 0x{span.end_addr:08X} > 0x{profile.app_end:08X}"
        )


def validate_gbl_image(
    gbl_bytes: bytes,
    board: str,
    expected_product_id: bytes | None = None,
) -> GblValidationResult:
    """Validate a GBL3 binary image against strict integrity and board rules.

    Checks performed before any hardware is touched:
    1. GBL3 header magic (0x03A617EB) and header length (8 bytes).
    2. Sequential TLV parsing with strict bounds (rejects truncated TLVs).
    3. Trailing GBL_TAG_END (0xFC0404FC, length 4) with no trailing bytes and
       valid IEEE 802.3 CRC-32 over all preceding bytes.
    4. Rejection of GBL_TAG_BOOTLOADER / GBL_TAG_SE_UPGRADE tags so an
       application flash operation cannot overwrite the bootloader.
    5. Strict flash bounds and board-address-base matching for all program
       tags (GBL_TAG_PROG, GBL_TAG_PROG_LZ4, GBL_TAG_PROG_LZMA,
       GBL_TAG_ERASEPROG).
    6. Optional SL_APPLICATION_PRODUCT_ID verification from GBL_TAG_APPLICATION.
    """
    if board not in BOARD_PROFILES:
        valid = ", ".join(sorted(BOARD_PROFILES))
        raise GblValidationError(f"Unsupported board '{board}' (expected one of: {valid})")
    profile = BOARD_PROFILES[board]

    if len(gbl_bytes) < 28:
        raise GblValidationError(
            f"GBL image too short ({len(gbl_bytes)} bytes); truncated or invalid"
        )

    first_tag, first_len = struct.unpack_from("<II", gbl_bytes, 0)
    if first_tag != GBL_TAG_HEADER_V3:
        raise GblValidationError(
            f"Invalid GBL3 magic: expected 0x{GBL_TAG_HEADER_V3:08X}, "
            f"got 0x{first_tag:08X}"
        )
    if first_len != 8:
        raise GblValidationError(
            f"Invalid GBL3 header length: expected 8, got {first_len}"
        )

    tags: list[GblTag] = []
    offset = 0
    total_len = len(gbl_bytes)
    end_tag_found = False

    while offset < total_len:
        if offset + 8 > total_len:
            raise GblValidationError(
                f"Truncated TLV header at offset 0x{offset:X} "
                f"({total_len - offset} bytes remaining)"
            )
        tag_id, tag_len = struct.unpack_from("<II", gbl_bytes, offset)
        payload_start = offset + 8
        payload_end = payload_start + tag_len
        if payload_end > total_len:
            raise GblValidationError(
                f"Truncated TLV payload for tag 0x{tag_id:08X} at offset "
                f"0x{offset:X}: declared {tag_len} bytes, only "
                f"{total_len - payload_start} bytes available"
            )
        payload = gbl_bytes[payload_start:payload_end]
        tags.append(GblTag(tag_id=tag_id, offset=offset, length=tag_len, payload=payload))
        offset = payload_end

        if tag_id == GBL_TAG_END:
            end_tag_found = True
            if offset != total_len:
                raise GblValidationError(
                    f"Unexpected {total_len - offset} trailing bytes after GBL_TAG_END"
                )
            break

    if not end_tag_found:
        raise GblValidationError("Missing trailing GBL_TAG_END (0xFC0404FC)")

    end_tag = tags[-1]
    if end_tag.length != 4:
        raise GblValidationError(
            f"Invalid GBL_TAG_END length: expected 4, got {end_tag.length}"
        )

    stored_crc = struct.unpack("<I", end_tag.payload)[0]
    computed_crc = zlib.crc32(gbl_bytes[:-4]) & 0xFFFFFFFF
    if stored_crc != computed_crc:
        raise GblValidationError(
            f"GBL3 CRC-32 mismatch: stored 0x{stored_crc:08X}, "
            f"computed 0x{computed_crc:08X}"
        )

    gbl_version, gbl_type = struct.unpack("<II", tags[0].payload)
    if gbl_version != 0x03000000:
        raise GblValidationError(
            f"Unsupported GBL3 version: expected 0x03000000, got 0x{gbl_version:08X}"
        )
    if (gbl_type & 1) != 0:
        raise GblValidationError(
            f"Encrypted GBL3 images are rejected (gbl_type=0x{gbl_type:08X})"
        )

    app_info: GblAppInfo | None = None
    spans: list[GblProgramSpan] = []

    for tag in tags[1:-1]:
        if tag.tag_id == GBL_TAG_BOOTLOADER:
            raise GblValidationError(
                "GBL_TAG_BOOTLOADER (0xF50909F5) is blocked by anti-bricking policy"
            )
        if tag.tag_id == GBL_TAG_SE_UPGRADE:
            raise GblValidationError(
                "GBL_TAG_SE_UPGRADE (0x5EA617EB) is blocked for application flashing"
            )
        if tag.tag_id == GBL_TAG_APPLICATION:
            if app_info is not None:
                raise GblValidationError("Duplicate GBL_TAG_APPLICATION tag")
            if tag.length < 28:
                raise GblValidationError(
                    f"Truncated GBL_TAG_APPLICATION: expected >= 28 bytes, got {tag.length}"
                )
            app_type, app_ver, app_caps = struct.unpack_from("<III", tag.payload, 0)
            prod_id = tag.payload[12:28]
            app_info = GblAppInfo(
                app_type=app_type,
                version=app_ver,
                capabilities=app_caps,
                product_id=prod_id,
            )
        elif tag.tag_id in PROG_TAGS:
            if tag.tag_id == GBL_TAG_PROG_LZMA:
                raise GblValidationError(
                    "GBL_TAG_PROG_LZMA (0xFD0707FD) is rejected: uncompressed flash bounds cannot be verified"
                )
            if tag.length < 4:
                raise GblValidationError(
                    f"Truncated program tag 0x{tag.tag_id:08X}: "
                    f"length {tag.length} < 4"
                )
            start_addr = struct.unpack_from("<I", tag.payload, 0)[0]
            data_bytes = tag.payload[4:]
            if len(data_bytes) == 0:
                raise GblValidationError(
                    f"Empty (0-byte) program tag 0x{tag.tag_id:08X} at offset 0x{tag.offset:X}"
                )
            effective_len = len(data_bytes)
            if tag.tag_id == GBL_TAG_PROG_LZ4:
                est_len = _estimate_lz4_uncompressed_len(data_bytes)
                if est_len is None or est_len <= 0:
                    raise GblValidationError(
                        f"Unverified GBL_TAG_PROG_LZ4 payload at offset 0x{tag.offset:X}: "
                        "cannot prove uncompressed flash bounds"
                    )
                if est_len > effective_len:
                    effective_len = est_len
            end_addr = start_addr + effective_len
            span = GblProgramSpan(
                tag_id=tag.tag_id,
                start_addr=start_addr,
                end_addr=end_addr,
                payload_len=len(data_bytes),
            )
            _check_program_span_bounds(span, profile)
            spans.append(span)
        elif tag.tag_id not in ALLOWED_NON_PROG_TAGS:
            raise GblValidationError(
                f"Unknown GBL3 TLV tag 0x{tag.tag_id:08X} at offset 0x{tag.offset:X}"
            )

    if not spans:
        raise GblValidationError(
            "GBL3 image contains no flash program tags (GBL_TAG_PROG / GBL_TAG_PROG_LZ4)"
        )

    req_product_id = (
        expected_product_id if expected_product_id is not None else profile.product_id
    )
    if req_product_id is not None:
        if len(req_product_id) != 16:
            raise GblValidationError(
                f"Expected product ID must be 16 bytes, got {len(req_product_id)}"
            )
        if app_info is None:
            raise GblValidationError(
                "GBL_TAG_APPLICATION missing; cannot verify SL_APPLICATION_PRODUCT_ID"
            )
        if app_info.product_id != req_product_id:
            raise GblValidationError(
                f"SL_APPLICATION_PRODUCT_ID mismatch: expected "
                f"{req_product_id.hex()}, got {app_info.product_id.hex()}"
            )

    min_addr = min(s.start_addr for s in spans)
    max_addr = max(s.end_addr for s in spans)

    return GblValidationResult(
        board=profile.name,
        total_bytes=total_len,
        gbl_version=gbl_version,
        gbl_type=gbl_type,
        crc32=computed_crc,
        app_info=app_info,
        program_spans=tuple(spans),
        min_addr=min_addr,
        max_addr=max_addr,
        tag_count=len(tags),
    )


def _import_pyserial():
    """Import pyserial lazily so --check-only and unit tests work without it."""
    try:
        import serial  # type: ignore[import-not-found]
    except ImportError as exc:
        raise FlashError(
            "pyserial is required for hardware flashing. "
            "Install it with: pip install pyserial"
        ) from exc
    return serial


def _read_until_token(
    port: BinaryIO,
    token: bytes,
    timeout_s: float,
) -> tuple[bool, bytes]:
    """Read from serial port until token appears or timeout expires."""
    deadline = time.monotonic() + timeout_s
    buf = bytearray()
    while time.monotonic() < deadline:
        chunk = port.read(min(64, max(1, getattr(port, "in_waiting", 0))))
        if chunk:
            buf.extend(chunk)
            if token in buf:
                return True, bytes(buf)
        else:
            time.sleep(0.02)
    return False, bytes(buf)


def _open_bootloader_serial(
    serial_mod,
    port_path: str,
    profile: BoardProfile,
    timeout: float,
):
    """Open the Gecko Bootloader port with CP2102N-safe flow-control settings.

    Explicitly sets xonxoff=False and asserts RTS (ser.rts = True) whenever
    opening with rtscts=False so CP2102N never stalls ZBT-1's
    SL_SERIAL_UART_FLOW_CONTROL=1 bootloader.
    """
    ser = serial_mod.Serial(
        port=port_path,
        baudrate=profile.bootloader_baud,
        timeout=timeout,
        rtscts=False,
        xonxoff=False,
    )
    try:
        ser.rts = True
    except Exception:
        ser.close()
        raise
    return ser


def probe_bootloader_prompt(
    port: BinaryIO,
    timeout_s: float = 2.0,
    probe_interval_s: float = BOOTLOADER_PROBE_INTERVAL_S,
) -> tuple[bool, bytes]:
    """Send single-byte LF every probe_interval_s and verify 'BL >' prompt."""
    deadline = time.monotonic() + timeout_s
    buf = bytearray()
    while True:
        port.write(b"\n")
        if hasattr(port, "flush"):
            port.flush()

        slice_end = min(deadline, time.monotonic() + probe_interval_s)
        while time.monotonic() < slice_end:
            chunk = port.read(min(64, max(1, getattr(port, "in_waiting", 0))))
            if chunk:
                buf.extend(chunk)
                if GECKO_BOOTLOADER_PROMPT in buf:
                    return True, bytes(buf)
            else:
                time.sleep(0.02)

        if time.monotonic() >= deadline:
            return False, bytes(buf)


def enter_bootloader_via_znp(
    port_path: str,
    profile: BoardProfile,
    app_baud: int | None = None,
    timeout_s: float = 3.0,
) -> bool:
    """Send ZNP SYS_RESET_REQ Type=0x02 at app baud and verify 'BL >' at 115200."""
    serial = _import_pyserial()
    baud = app_baud if app_baud is not None else profile.app_baud
    frame = build_znp_bootloader_reset_frame()

    for _attempt in range(2):
        # Allow >100 ms idle gap so any prior 115200 bps bootloader probe
        # garbage clears via the firmware's 100 ms ZNP sniffer idle timeout.
        time.sleep(0.15)
        with serial.Serial(
            port=port_path,
            baudrate=baud,
            timeout=0.1,
            rtscts=profile.app_rtscts,
        ) as ser:
            ser.reset_input_buffer()
            ser.write(frame)
            ser.flush()

        with _open_bootloader_serial(serial, port_path, profile, timeout=0.1) as ser:
            ser.reset_input_buffer()
            found, _ = probe_bootloader_prompt(ser, timeout_s=timeout_s)
            if found:
                return True

    return False


def xmodem_send(
    port: BinaryIO,
    data: bytes,
    timeout_s: float = 10.0,
    max_retries: int = 16,
) -> int:
    """Transfer payload over XMODEM-CRC (128-byte blocks) to Gecko Bootloader.

    Returns the number of 128-byte blocks acknowledged.
    """
    if not data:
        raise FlashError("Refusing to XMODEM-send empty payload")

    # Wait for initial 'C' (CRC mode request) from Gecko Bootloader.
    deadline = time.monotonic() + timeout_s
    got_c = False
    while time.monotonic() < deadline:
        ch = port.read(1)
        if ch == bytes([XMODEM_CRC_REQ]):
            got_c = True
            break
    if not got_c:
        raise FlashError("Timed out waiting for XMODEM-CRC 'C' handshake from bootloader")

    # Drain any duplicate queued 'C' bytes without blocking before sending block 1.
    while getattr(port, "in_waiting", 0) > 0:
        extra = port.read(1)
        if extra != bytes([XMODEM_CRC_REQ]):
            break

    total_blocks = (len(data) + XMODEM_BLOCK_SIZE - 1) // XMODEM_BLOCK_SIZE
    for idx in range(total_blocks):
        block_num = (idx + 1) & 0xFF
        chunk = data[idx * XMODEM_BLOCK_SIZE : (idx + 1) * XMODEM_BLOCK_SIZE]
        packet = build_xmodem_packet(block_num, chunk)

        acked = False
        for _ in range(max_retries):
            port.write(packet)
            if hasattr(port, "flush"):
                port.flush()
            resp = b""
            for _ in range(16):
                resp = port.read(1)
                if resp != bytes([XMODEM_CRC_REQ]):
                    break
            if resp == bytes([XMODEM_ACK]):
                acked = True
                break
            if resp == bytes([XMODEM_CAN]):
                raise FlashError(
                    f"Bootloader cancelled XMODEM transfer at block {idx + 1}/{total_blocks}"
                )
            # On NAK, timeout, or stray byte, retry this block.
        if not acked:
            raise FlashError(
                f"XMODEM block {idx + 1}/{total_blocks} failed after {max_retries} retries"
            )

    # Send EOT and wait for ACK.
    for _ in range(max_retries):
        port.write(bytes([XMODEM_EOT]))
        if hasattr(port, "flush"):
            port.flush()
        resp = port.read(1)
        if resp == bytes([XMODEM_ACK]):
            return total_blocks
        if resp == bytes([XMODEM_CAN]):
            raise FlashError("Bootloader cancelled XMODEM transfer at EOT")
    raise FlashError("Bootloader did not ACK XMODEM EOT")


def flash_via_gecko_bootloader(
    port_path: str,
    gbl_bytes: bytes,
    profile: BoardProfile,
    run_after_flash: bool = True,
) -> int:
    """Upload validated GBL3 image via Gecko Bootloader menu ('1' -> XMODEM -> '2')."""
    serial = _import_pyserial()
    with _open_bootloader_serial(serial, port_path, profile, timeout=5.0) as ser:
        ser.reset_input_buffer()
        found, banner = probe_bootloader_prompt(ser, timeout_s=2.5)
        if not found:
            raise FlashError(
                f"Gecko Bootloader prompt 'BL >' not detected on {port_path} "
                f"at {profile.bootloader_baud} bps (received: {banner!r})"
            )

        # Select menu option '1' (upload gbl).
        ser.write(b"1")
        ser.flush()

        blocks = xmodem_send(ser, gbl_bytes)

        # Wait briefly for upload completion banner and 'BL >' prompt.
        ok, tail = _read_until_token(ser, GECKO_BOOTLOADER_PROMPT, timeout_s=5.0)
        if b"Serial upload aborted" in tail or b"error" in tail.lower():
            raise FlashError(f"Gecko Bootloader rejected uploaded GBL: {tail!r}")

        if run_after_flash:
            if not ok:
                ok, tail = probe_bootloader_prompt(ser, timeout_s=2.0)
            if not ok:
                raise FlashError(
                    f"Gecko Bootloader prompt 'BL >' not detected after upload; "
                    f"refusing to send '2' (received: {tail!r})"
                )
            ser.write(b"2")
            ser.flush()
            if hasattr(ser, "timeout"):
                ser.timeout = 0.1
            reappeared, _ = _read_until_token(
                ser, GECKO_BOOTLOADER_PROMPT, timeout_s=RUN_APPLICATION_DELAY_S
            )
            if reappeared:
                raise FlashError(
                    "Bootloader returned to 'BL >' after 'run': image rejected or early crash"
                )

        return blocks


def delegate_universal_silabs_flasher(
    port_path: str,
    gbl_path: Path | None,
    enter_bootloader_only: bool,
) -> int:
    """Delegate stock EmberZNet/OpenThread RCP bootloader entry/flash."""
    if enter_bootloader_only:
        raise FlashError(
            "--enter-bootloader-only is not supported with universal-silabs-flasher"
        )
    exe = shutil.which("universal-silabs-flasher")
    if exe is None:
        raise FlashError(
            "Device did not respond to ZNP bootloader trigger and "
            "'universal-silabs-flasher' is not installed. "
            "Install it with `pip install universal-silabs-flasher` to enter "
            "Gecko Bootloader from stock EmberZNet or OpenThread RCP firmware."
        )

    if gbl_path is None:
        raise FlashError("Missing --gbl path for universal-silabs-flasher")
    cmd = [
        exe,
        "--device",
        port_path,
        "flash",
        "--allow-cross-flashing",
        "--firmware",
        str(gbl_path),
    ]

    proc = subprocess.run(cmd, check=False)
    if proc.returncode != 0:
        raise FlashError(
            f"universal-silabs-flasher exited with status {proc.returncode}"
        )
    return proc.returncode


def _parse_hex_product_id(value: str | None) -> bytes | None:
    if value is None:
        return None
    cleaned = value.strip().lower().removeprefix("0x").replace("-", "")
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"Invalid hex product ID '{value}': {exc}"
        ) from exc
    if len(raw) != 16:
        raise argparse.ArgumentTypeError(
            f"--expected-product-id must be 16 bytes (32 hex chars), got {len(raw)} bytes"
        )
    return raw


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Safe anti-bricking EFR32 GBL3 flasher for Connect ZBT-1 and ZBT-2 MG24."
    )
    parser.add_argument(
        "--board",
        required=True,
        choices=sorted(BOARD_PROFILES.keys()),
        help="Target board profile (zbt1-mg21 or zbt2-mg24).",
    )
    parser.add_argument(
        "--port",
        help="Serial device path (e.g. /dev/ttyUSB0 or COM3). Not needed with --check-only.",
    )
    parser.add_argument(
        "--gbl",
        type=Path,
        help="Path to GBL3 firmware image (.gbl). Not needed with --enter-bootloader-only.",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Validate the .gbl image without opening any serial port.",
    )
    parser.add_argument(
        "--enter-bootloader-only",
        action="store_true",
        help="Enter Gecko Bootloader and verify 'BL >' prompt without flashing.",
    )
    parser.add_argument(
        "--entry-mode",
        choices=("auto", "znp", "bootloader", "silabs-flasher"),
        default="auto",
        help="Bootloader entry method (default: auto).",
    )
    parser.add_argument(
        "--app-baud",
        type=int,
        default=None,
        help="Override running application UART baudrate for ZNP bootloader trigger.",
    )
    parser.add_argument(
        "--expected-product-id",
        type=_parse_hex_product_id,
        default=None,
        help="Optional 16-byte SL_APPLICATION_PRODUCT_ID (32 hex chars) to enforce.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    profile = BOARD_PROFILES[args.board]
    expected_pid = args.expected_product_id

    if args.check_only and args.enter_bootloader_only:
        parser.error("--check-only and --enter-bootloader-only are mutually exclusive")
    if args.enter_bootloader_only and args.entry_mode == "silabs-flasher":
        parser.error(
            "--enter-bootloader-only is not supported with --entry-mode silabs-flasher"
        )

    gbl_bytes: bytes | None = None
    if not args.enter_bootloader_only:
        if args.gbl is None:
            parser.error("--gbl is required unless --enter-bootloader-only is set")
        if not args.gbl.is_file():
            print(f"ERROR: GBL file not found: {args.gbl}", file=sys.stderr)
            return 2
        gbl_bytes = args.gbl.read_bytes()
        try:
            res = validate_gbl_image(
                gbl_bytes,
                board=args.board,
                expected_product_id=expected_pid,
            )
        except GblValidationError as exc:
            print(f"VALIDATION FAILED: {exc}", file=sys.stderr)
            return 1

        print(
            f"GBL3 OK: board={res.board} ({profile.chip}) "
            f"size={res.total_bytes} B crc32=0x{res.crc32:08X} "
            f"flash=0x{res.min_addr:08X}..0x{res.max_addr:08X} "
            f"tags={res.tag_count}"
        )
        if args.check_only:
            return 0

    if not args.port:
        parser.error("--port is required when talking to hardware")

    try:
        in_bootloader = False
        if args.entry_mode == "silabs-flasher":
            delegate_universal_silabs_flasher(
                args.port, args.gbl, args.enter_bootloader_only
            )
            return 0

        if args.entry_mode in ("auto", "bootloader"):
            serial = _import_pyserial()
            with _open_bootloader_serial(serial, args.port, profile, timeout=0.1) as ser:
                ser.reset_input_buffer()
                in_bootloader, _ = probe_bootloader_prompt(ser, timeout_s=1.0)

        if not in_bootloader and args.entry_mode in ("auto", "znp"):
            print(
                f"Sending ZNP SYS_RESET_REQ Type=0x02 "
                f"({build_znp_bootloader_reset_frame().hex(' ').upper()}) on {args.port}..."
            )
            in_bootloader = enter_bootloader_via_znp(
                args.port, profile, app_baud=args.app_baud
            )

        if not in_bootloader:
            if args.entry_mode == "auto":
                print(
                    "ZNP bootloader trigger did not yield 'BL >'; "
                    "falling back to universal-silabs-flasher..."
                )
                delegate_universal_silabs_flasher(
                    args.port, args.gbl, args.enter_bootloader_only
                )
                return 0
            raise FlashError(
                f"Failed to enter Gecko Bootloader on {args.port} "
                f"(mode={args.entry_mode})"
            )

        print(f"Gecko Bootloader ready ('BL >') on {args.port} at {profile.bootloader_baud} bps.")
        if args.enter_bootloader_only:
            return 0

        assert gbl_bytes is not None
        blocks = flash_via_gecko_bootloader(args.port, gbl_bytes, profile)
        print(f"Flashed {len(gbl_bytes)} bytes ({blocks} XMODEM blocks) and booted app.")
        return 0
    except FlashError as exc:
        print(f"FLASH ERROR: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
