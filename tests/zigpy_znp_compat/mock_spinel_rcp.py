# SPDX-License-Identifier: MIT OR Apache-2.0
"""Async TCP mock Spinel RCP server (IID 1, HDLC-Lite) + Zigbee 3.0 RF peer simulator.

Implements the exact OpenThread Spinel Multi-IID framing and Zigbee PRO
IEEE 802.15.4 / NWK AES-128-CCM* / APS / ZDO / ZCL wire formats expected by
``zigbee-ncp-host`` so ``zigpy`` + ``zigpy-znp`` and raw Z2M ZNP clients can be
tested end-to-end with zero physical radio hardware.
"""

from __future__ import annotations

import asyncio
import logging
import struct
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESCCM

LOGGER = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# HDLC-Lite & CRC-16 constants (matching ieee802154-core/src/crc.rs & spinel.rs)
# ---------------------------------------------------------------------------

HDLC_FLAG = 0x7E
HDLC_ESCAPE = 0x7D
HDLC_XON = 0x11
HDLC_XOFF = 0x13
HDLC_VENDOR = 0xF8
HDLC_ESCAPE_XOR = 0x20
HDLC_SPECIAL = frozenset((HDLC_FLAG, HDLC_ESCAPE, HDLC_XON, HDLC_XOFF, HDLC_VENDOR))

CRC16_POLY_REFLECTED = 0x8408
HDLC_FCS_INIT = 0xFFFF
HDLC_FCS_GOOD = 0xF0B8


def _build_crc16_table() -> list[int]:
    table = [0] * 256
    for i in range(256):
        c = i
        for _ in range(8):
            if c & 1:
                c = (c >> 1) ^ CRC16_POLY_REFLECTED
            else:
                c >>= 1
        table[i] = c
    return table


_CRC16_TABLE = _build_crc16_table()


def crc16_ccitt_update(crc: int, data: bytes) -> int:
    for b in data:
        crc = (crc >> 8) ^ _CRC16_TABLE[(crc ^ b) & 0xFF]
    return crc


def ieee802154_fcs(data: bytes) -> int:
    """IEEE 802.15.4 FCS (CRC-16/KERMIT: poly 0x8408, init 0x0000)."""
    return crc16_ccitt_update(0x0000, data)


def hdlc_fcs(data: bytes) -> int:
    """HDLC-Lite PPP FCS-16 (poly 0x8408, init 0xFFFF, final XOR 0xFFFF)."""
    return crc16_ccitt_update(HDLC_FCS_INIT, data) ^ 0xFFFF


def encode_hdlc(payload: bytes) -> bytes:
    """Encode a Spinel payload into an HDLC-Lite frame with 2-byte LE PPP FCS."""
    fcs = hdlc_fcs(payload)
    raw = payload + struct.pack("<H", fcs)
    out = bytearray([HDLC_FLAG])
    for b in raw:
        if b in HDLC_SPECIAL:
            out.append(HDLC_ESCAPE)
            out.append(b ^ HDLC_ESCAPE_XOR)
        else:
            out.append(b)
    out.append(HDLC_FLAG)
    return bytes(out)


class HdlcDecoder:
    """Streaming HDLC-Lite decoder yielding verified Spinel frame payloads."""

    def __init__(self, max_len: int = 2048) -> None:
        self._buf = bytearray()
        self._escape = False
        self._max_len = max_len

    def feed(self, data: bytes) -> list[bytes]:
        frames: list[bytes] = []
        for b in data:
            if b == HDLC_FLAG:
                if len(self._buf) >= 3 and not self._escape:
                    if crc16_ccitt_update(HDLC_FCS_INIT, self._buf) == HDLC_FCS_GOOD:
                        frames.append(bytes(self._buf[:-2]))
                self._buf.clear()
                self._escape = False
            elif b == HDLC_ESCAPE:
                self._escape = True
            else:
                if self._escape:
                    b ^= HDLC_ESCAPE_XOR
                    self._escape = False
                if len(self._buf) < self._max_len:
                    self._buf.append(b)
        return frames


# ---------------------------------------------------------------------------
# Spinel protocol constants & codecs (IID 1 = Zigbee)
# ---------------------------------------------------------------------------

IID_THREAD = 0
IID_ZIGBEE = 1

CMD_NOOP = 0
CMD_RESET = 1
CMD_PROP_VALUE_GET = 2
CMD_PROP_VALUE_SET = 3
CMD_PROP_VALUE_INSERT = 4
CMD_PROP_VALUE_REMOVE = 5
CMD_PROP_VALUE_IS = 6
CMD_PROP_VALUE_INSERTED = 7
CMD_PROP_VALUE_REMOVED = 8
CMD_SOFT_RESET_IID = 0x3C00

PROP_LAST_STATUS = 0
PROP_PROTOCOL_VERSION = 1
PROP_NCP_VERSION = 2
PROP_INTERFACE_TYPE = 3
PROP_CAPS = 5
PROP_HWADDR = 8
PROP_PHY_ENABLED = 32
PROP_PHY_CHAN = 33
PROP_PHY_TX_POWER = 37
PROP_MAC_SCAN_STATE = 48
PROP_MAC_SCAN_MASK = 49
PROP_MAC_SCAN_PERIOD = 50
PROP_MAC_15_4_LADDR = 52
PROP_MAC_15_4_SADDR = 53
PROP_MAC_15_4_PANID = 54
PROP_MAC_RAW_STREAM_ENABLED = 55
PROP_MAC_ENERGY_SCAN_RESULT = 57
PROP_MAC_RX_ON_WHEN_IDLE = 59
PROP_STREAM_RAW = 113
PROP_RADIO_CAPS = 0x120B
PROP_MAC_SRC_MATCH_ENABLED = 0x1303
PROP_MAC_SRC_MATCH_SHORT_ENTRIES = 0x1304
PROP_MAC_SRC_MATCH_EXT_ENTRIES = 0x1305
PROP_MAX_CHILDREN = 0x150C

RADIO_CAPS_ACK_TIMEOUT = 1 << 0
RADIO_CAPS_ENERGY_SCAN = 1 << 1
SPINEL_SCAN_STATE_IDLE = 0
SPINEL_SCAN_STATE_ENERGY = 2

SPINEL_STATUS_OK = 0
SPINEL_STATUS_UNIMPLEMENTED = 4
SPINEL_STATUS_NO_ACK = 17
SPINEL_STATUS_RESET_POWER_ON = 112
SPINEL_STATUS_RESET_SOFTWARE = 114

PROPS_WITH_PROP_ID = frozenset((
    CMD_PROP_VALUE_GET,
    CMD_PROP_VALUE_SET,
    CMD_PROP_VALUE_INSERT,
    CMD_PROP_VALUE_REMOVE,
    CMD_PROP_VALUE_IS,
    CMD_PROP_VALUE_INSERTED,
    CMD_PROP_VALUE_REMOVED,
))


def encode_uint21(val: int) -> bytes:
    if val < 0x80:
        return bytes([val])
    if val < 0x4000:
        return bytes([(val & 0x7F) | 0x80, val >> 7])
    return bytes([(val & 0x7F) | 0x80, ((val >> 7) & 0x7F) | 0x80, val >> 14])


def decode_uint21(data: bytes, offset: int = 0) -> tuple[int, int]:
    b0 = data[offset]
    if b0 < 0x80:
        return b0, offset + 1
    b1 = data[offset + 1]
    val = (b0 & 0x7F) | ((b1 & 0x7F) << 7)
    if b1 < 0x80:
        return val, offset + 2
    b2 = data[offset + 2]
    return val | (b2 << 14), offset + 3


def encode_spinel_frame(
    iid: int,
    tid: int,
    cmd: int,
    prop: Optional[int] = None,
    payload: bytes = b"",
) -> bytes:
    hdr = 0x80 | ((iid & 0x03) << 4) | (tid & 0x0F)
    out = bytearray([hdr])
    out.extend(encode_uint21(cmd))
    if prop is not None:
        out.extend(encode_uint21(prop))
    out.extend(payload)
    return bytes(out)


def decode_spinel_frame(raw: bytes) -> tuple[int, int, int, Optional[int], bytes]:
    if not raw or (raw[0] & 0xC0) != 0x80:
        raise ValueError(f"Invalid Spinel header: {raw[:4].hex()}")
    iid = (raw[0] >> 4) & 0x03
    tid = raw[0] & 0x0F
    cmd, pos = decode_uint21(raw, 1)
    prop: Optional[int] = None
    if cmd in PROPS_WITH_PROP_ID:
        prop, pos = decode_uint21(raw, pos)
    return iid, tid, cmd, prop, raw[pos:]


def decode_stream_raw_tx(payload: bytes) -> tuple[bytes, dict[str, Any]]:
    """Decode OpenThread StreamRaw TX payload (u16 LE len || psdu || meta) or bare PSDU."""
    if len(payload) >= 2:
        psdu_len = struct.unpack_from("<H", payload, 0)[0]
        if 3 <= psdu_len <= 127 and len(payload) >= 2 + psdu_len:
            psdu = payload[2 : 2 + psdu_len]
            meta_raw = payload[2 + psdu_len :]
            meta: dict[str, Any] = {}
            if len(meta_raw) >= 1:
                meta["channel"] = meta_raw[0]
            if len(meta_raw) >= 3:
                meta["max_csma_backoffs"] = meta_raw[1]
                meta["max_frame_retries"] = meta_raw[2]
            return psdu, meta
    return payload, {}


def encode_stream_raw_rx(
    psdu: bytes,
    rssi: int = -45,
    noise_floor: int = -95,
    flags: int = 0,
    channel: int = 15,
    lqi: int = 220,
    timestamp_us: Optional[int] = None,
    rx_error: int = 0,
) -> bytes:
    """Encode OpenThread Spinel PROP_STREAM_RAW RX payload (d c c S t(C C X) t(i))."""
    if timestamp_us is None:
        timestamp_us = int(time.monotonic() * 1_000_000) & 0xFFFF_FFFF_FFFF_FFFF
    err_bytes = encode_uint21(rx_error)
    return (
        struct.pack("<H", len(psdu))
        + psdu
        + struct.pack(
            "<bbHHBBQ",
            rssi,
            noise_floor,
            flags,
            10,  # struct_len = 1 + 1 + 8
            channel,
            lqi,
            timestamp_us,
        )
        + struct.pack("<H", len(err_bytes))
        + err_bytes
    )


# ---------------------------------------------------------------------------
# IEEE 802.15.4 + Zigbee PRO NWK (AES-128-CCM*) + APS + ZDO + ZCL codecs
# ---------------------------------------------------------------------------


def parse_mac_data_frame(psdu: bytes) -> Optional[dict[str, Any]]:
    """Parse an IEEE 802.15.4 Data frame (with or without trailing 2-byte FCS)."""
    if len(psdu) < 9:
        return None
    fcf = struct.unpack_from("<H", psdu, 0)[0]
    frame_type = fcf & 0x07
    if frame_type != 1:  # Data
        return None
    ack_req = bool((fcf >> 5) & 1)
    pan_comp = bool((fcf >> 6) & 1)
    dst_mode = (fcf >> 10) & 0x03
    src_mode = (fcf >> 14) & 0x03
    seq = psdu[2]
    pos = 3

    dst_pan = None
    dst_addr = None
    if dst_mode == 2:
        dst_pan, dst_addr = struct.unpack_from("<HH", psdu, pos)
        pos += 4
    elif dst_mode == 3:
        dst_pan, dst_addr = struct.unpack_from("<HQ", psdu, pos)
        pos += 10

    src_pan = None
    src_addr = None
    if src_mode != 0:
        if not pan_comp or dst_mode == 0:
            src_pan = struct.unpack_from("<H", psdu, pos)[0]
            pos += 2
        if src_mode == 2:
            src_addr = struct.unpack_from("<H", psdu, pos)[0]
            pos += 2
        elif src_mode == 3:
            src_addr = struct.unpack_from("<Q", psdu, pos)[0]
            pos += 8

    # Strip 2-byte FCS if present and valid (or assume trailing 2B FCS)
    if len(psdu) >= pos + 2:
        payload = psdu[pos:-2]
    else:
        payload = psdu[pos:]

    return {
        "fcf": fcf,
        "seq": seq,
        "ack_req": ack_req,
        "dst_pan": dst_pan,
        "dst_addr": dst_addr,
        "dst_mode": dst_mode,
        "src_pan": src_pan,
        "src_addr": src_addr,
        "src_mode": src_mode,
        "payload": payload,
    }


def build_mac_data_frame(
    pan_id: int,
    dst_short: int,
    src_short: int,
    seq: int,
    payload: bytes,
    ack_req: bool = True,
) -> bytes:
    """Build an IEEE 802.15.4-2003 Data frame (short-to-short, PAN compression) + FCS."""
    fcf = (
        0x0001  # Data
        | ((1 if (ack_req and dst_short < 0xFFF8) else 0) << 5)
        | (1 << 6)  # PAN ID compression
        | (2 << 10)  # dst Short
        | (2 << 14)  # src Short
    )
    body = struct.pack("<HBHHH", fcf, seq & 0xFF, pan_id, dst_short, src_short) + payload
    return body + struct.pack("<H", ieee802154_fcs(body))


def build_mac_data_request(
    pan_id: int,
    dst_short: int,
    src_short: int,
    seq: int,
) -> bytes:
    """Build an IEEE 802.15.4-2003 MAC Data Request (Poll, cmd=0x04) frame + FCS."""
    fcf = (
        0x0003  # MAC Command
        | (1 << 5)  # ACK request
        | (1 << 6)  # PAN ID compression
        | (2 << 10)  # dst Short
        | (2 << 14)  # src Short
    )
    body = struct.pack("<HBHHHB", fcf, seq & 0xFF, pan_id, dst_short, src_short, 0x04)
    return body + struct.pack("<H", ieee802154_fcs(body))


def decrypt_nwk_frame(
    nwk_bytes: bytes,
    network_key: bytes,
    fallback_src_ieee: int,
) -> Optional[dict[str, Any]]:
    """Parse and AES-128-CCM* decrypt a Zigbee PRO NWK frame."""
    if len(nwk_bytes) < 8:
        return None
    fcf, dst_addr, src_addr, radius, seq_num = struct.unpack_from("<HHHBB", nwk_bytes, 0)
    frame_type = fcf & 0x03
    proto_ver = (fcf >> 2) & 0x0F
    if proto_ver != 2:
        return None
    security = bool((fcf >> 9) & 1)
    source_route = bool((fcf >> 10) & 1)
    has_dst_ieee = bool((fcf >> 11) & 1)
    has_src_ieee = bool((fcf >> 12) & 1)
    has_multicast = bool((fcf >> 8) & 1)

    pos = 8
    dst_ieee = None
    src_ieee = None
    if has_dst_ieee:
        dst_ieee = struct.unpack_from("<Q", nwk_bytes, pos)[0]
        pos += 8
    if has_src_ieee:
        src_ieee = struct.unpack_from("<Q", nwk_bytes, pos)[0]
        pos += 8
    if has_multicast:
        pos += 1
    source_route_info: Optional[dict[str, Any]] = None
    if source_route:
        relay_count = nwk_bytes[pos]
        relay_index = nwk_bytes[pos + 1]
        relays = [
            struct.unpack_from("<H", nwk_bytes, pos + 2 + i * 2)[0]
            for i in range(relay_count)
        ]
        source_route_info = {
            "relay_count": relay_count,
            "relay_index": relay_index,
            "relays": relays,
        }
        pos += 2 + relay_count * 2

    nwk_hdr_bytes = nwk_bytes[:pos]

    if not security:
        return {
            "frame_type": frame_type,
            "dst_addr": dst_addr,
            "src_addr": src_addr,
            "radius": radius,
            "seq_num": seq_num,
            "dst_ieee": dst_ieee,
            "src_ieee": src_ieee,
            "source_route": source_route_info,
            "security": False,
            "payload": nwk_bytes[pos:],
        }

    if len(nwk_bytes) < pos + 5 + 4:
        return None
    sc_wire = nwk_bytes[pos]
    key_type = (sc_wire >> 3) & 0x03
    ext_nonce = bool((sc_wire >> 5) & 1)
    fc = struct.unpack_from("<I", nwk_bytes, pos + 1)[0]
    aux_pos = pos + 5
    aux_src_ieee = fallback_src_ieee
    if ext_nonce:
        aux_src_ieee = struct.unpack_from("<Q", nwk_bytes, aux_pos)[0]
        aux_pos += 8
    key_seq = 0
    if key_type == 1:
        key_seq = nwk_bytes[aux_pos]
        aux_pos += 1

    sc_crypto = (sc_wire & ~0x07) | 0x05  # EncMic32
    aux_crypto = bytes([sc_crypto]) + nwk_bytes[pos + 1 : aux_pos]
    aad = nwk_hdr_bytes + aux_crypto
    nonce = struct.pack("<QIB", aux_src_ieee, fc, sc_crypto)
    ct_and_mic = nwk_bytes[aux_pos:]

    try:
        plaintext = AESCCM(network_key, tag_length=4).decrypt(nonce, ct_and_mic, aad)
    except Exception as exc:
        LOGGER.debug("NWK CCM* decrypt failed (fc=%d, ieee=%016x): %s", fc, aux_src_ieee, exc)
        return None

    return {
        "frame_type": frame_type,
        "dst_addr": dst_addr,
        "src_addr": src_addr,
        "radius": radius,
        "seq_num": seq_num,
        "dst_ieee": dst_ieee,
        "src_ieee": src_ieee or aux_src_ieee,
        "source_route": source_route_info,
        "security": True,
        "nwk_fc": fc,
        "key_seq": key_seq,
        "payload": plaintext,
    }


def encrypt_nwk_frame(
    dst_addr: int,
    src_addr: int,
    src_ieee: int,
    nwk_seq: int,
    nwk_fc: int,
    network_key: bytes,
    aps_payload: bytes,
    key_seq: int = 0,
    radius: int = 30,
    frame_type: int = 0,
    end_device_initiator: bool = False,
) -> bytes:
    """Build and AES-128-CCM* encrypt a Zigbee PRO NWK frame."""
    fcf = (
        (frame_type & 0x03)
        | (2 << 2)  # Zigbee PRO
        | (1 << 6)  # Discover route enable
        | (1 << 9)  # Security
        | ((1 if end_device_initiator else 0) << 13)
    )
    nwk_hdr = struct.pack("<HHHBB", fcf, dst_addr, src_addr, radius, nwk_seq & 0xFF)

    # Aux security header: NetworkKey(1), extended_nonce=1 -> wire sc = 0x28, crypto sc = 0x2D
    sc_wire = (1 << 3) | (1 << 5)
    sc_crypto = sc_wire | 0x05
    aux_rest = struct.pack("<IQB", nwk_fc, src_ieee, key_seq & 0xFF)
    aux_wire = bytes([sc_wire]) + aux_rest
    aux_crypto = bytes([sc_crypto]) + aux_rest

    aad = nwk_hdr + aux_crypto
    nonce = struct.pack("<QIB", src_ieee, nwk_fc, sc_crypto)
    ct_and_mic = AESCCM(network_key, tag_length=4).encrypt(nonce, aps_payload, aad)
    return nwk_hdr + aux_wire + ct_and_mic


def parse_aps_frame(aps_bytes: bytes) -> Optional[dict[str, Any]]:
    """Parse a Zigbee APS Data or ACK frame."""
    if len(aps_bytes) < 2:
        return None
    fcf = aps_bytes[0]
    frame_type = fcf & 0x03
    delivery_mode = (fcf >> 2) & 0x03
    ack_format = bool((fcf >> 4) & 1)
    security = bool((fcf >> 5) & 1)
    ack_req = bool((fcf >> 6) & 1)
    ext_hdr = bool((fcf >> 7) & 1)

    if frame_type == 2:  # APS ACK
        if ack_format:
            return {"frame_type": 2, "aps_counter": aps_bytes[1]}
        if len(aps_bytes) < 8:
            return None
        dst_ep, cluster_id, profile_id, src_ep, counter = struct.unpack_from("<BHHBB", aps_bytes, 1)
        return {
            "frame_type": 2,
            "dst_ep": dst_ep,
            "cluster_id": cluster_id,
            "profile_id": profile_id,
            "src_ep": src_ep,
            "aps_counter": counter,
        }

    if frame_type != 0:  # Only handle APS Data here
        return {"frame_type": frame_type, "raw": aps_bytes}

    pos = 1
    dst_ep = None
    group_addr = None
    if delivery_mode == 3:  # Group
        group_addr = struct.unpack_from("<H", aps_bytes, pos)[0]
        pos += 2
    else:
        dst_ep = aps_bytes[pos]
        pos += 1

    cluster_id, profile_id, src_ep, aps_counter = struct.unpack_from("<HHBB", aps_bytes, pos)
    pos += 6
    fragmentation = 0
    block_num = None
    if ext_hdr and pos < len(aps_bytes):
        fragmentation = aps_bytes[pos] & 0x03
        pos += 1
        if fragmentation in (1, 2) and pos < len(aps_bytes):
            block_num = aps_bytes[pos]
            pos += 1

    return {
        "frame_type": 0,
        "delivery_mode": delivery_mode,
        "security": security,
        "ack_req": ack_req,
        "extended_header": ext_hdr,
        "fragmentation": fragmentation,
        "block_num": block_num,
        "dst_ep": dst_ep,
        "group_addr": group_addr,
        "cluster_id": cluster_id,
        "profile_id": profile_id,
        "src_ep": src_ep,
        "aps_counter": aps_counter,
        "payload": aps_bytes[pos:],
    }


def build_aps_data(
    dst_ep: int,
    cluster_id: int,
    profile_id: int,
    src_ep: int,
    aps_counter: int,
    payload: bytes,
    delivery_mode: int = 0,
    ack_req: bool = False,
    group_addr: Optional[int] = None,
) -> bytes:
    fcf = (delivery_mode << 2) | ((1 if ack_req else 0) << 6)
    if delivery_mode == 3:
        gid = (group_addr if group_addr is not None else dst_ep) & 0xFFFF
        return struct.pack(
            "<BHHHBB",
            fcf,
            gid,
            cluster_id & 0xFFFF,
            profile_id & 0xFFFF,
            src_ep & 0xFF,
            aps_counter & 0xFF,
        ) + payload
    return struct.pack(
        "<BBHHBB",
        fcf,
        dst_ep & 0xFF,
        cluster_id & 0xFFFF,
        profile_id & 0xFFFF,
        src_ep & 0xFF,
        aps_counter & 0xFF,
    ) + payload


def build_aps_ack(
    dst_ep: int,
    cluster_id: int,
    profile_id: int,
    src_ep: int,
    aps_counter: int,
) -> bytes:
    fcf = 0x02  # APS ACK, data format (ack_format = 0)
    return struct.pack(
        "<BBHHBB",
        fcf,
        dst_ep & 0xFF,
        cluster_id & 0xFFFF,
        profile_id & 0xFFFF,
        src_ep & 0xFF,
        aps_counter & 0xFF,
    )


def build_aps_frag_ack(
    dst_ep: int,
    cluster_id: int,
    profile_id: int,
    src_ep: int,
    aps_counter: int,
    block_num: int,
    ack_bitfield: int = 0x01,
) -> bytes:
    """Build an extended-header fragmented APS ACK frame (Zigbee PRO §2.2.5.1.8)."""
    fcf = 0x02 | 0x80  # APS ACK, data format (ack_format=0), extended_header=1
    frag = 0x01 if block_num == 0 else 0x02
    return struct.pack(
        "<BBHHBBBBB",
        fcf,
        dst_ep & 0xFF,
        cluster_id & 0xFFFF,
        profile_id & 0xFFFF,
        src_ep & 0xFF,
        aps_counter & 0xFF,
        frag,
        block_num & 0xFF,
        ack_bitfield & 0xFF,
    )


# ---------------------------------------------------------------------------
# Virtual Zigbee 3.0 Device Peer Model
# ---------------------------------------------------------------------------


@dataclass
class EndpointDescriptor:
    endpoint: int
    profile_id: int = 0x0104  # Zigbee HA
    device_id: int = 0x0100
    device_version: int = 1
    in_clusters: list[int] = field(default_factory=list)
    out_clusters: list[int] = field(default_factory=list)


@dataclass
class VirtualZigbeeDevice:
    short_addr: int
    ieee: int
    manufacturer: str
    model: str
    logical_type: int = 1  # 1 = Router, 2 = EndDevice
    rx_on_when_idle: bool = True
    parent_short: Optional[int] = None
    manufacturer_code: int = 0x115F
    endpoints: dict[int, EndpointDescriptor] = field(default_factory=dict)
    extra_attributes: dict[tuple[int, int], tuple[int, bytes]] = field(default_factory=dict)
    mac_seq: int = 1
    nwk_seq: int = 1
    nwk_fc: int = 10
    aps_counter: int = 1
    zcl_seq: int = 1
    on_off_state: bool = False
    auto_poll: bool = True
    drop_aps_ack: bool = False
    mac_no_ack: bool = False
    received_zcl_commands: list[dict[str, Any]] = field(default_factory=list)

    def next_mac_seq(self) -> int:
        v = self.mac_seq
        self.mac_seq = (self.mac_seq + 1) & 0xFF
        return v

    def next_nwk_seq(self) -> int:
        v = self.nwk_seq
        self.nwk_seq = (self.nwk_seq + 1) & 0xFF
        return v

    def next_nwk_fc(self) -> int:
        v = self.nwk_fc
        self.nwk_fc += 1
        return v

    def next_aps_counter(self) -> int:
        v = self.aps_counter
        self.aps_counter = (self.aps_counter + 1) & 0xFF
        return v

    def next_zcl_seq(self) -> int:
        v = self.zcl_seq
        self.zcl_seq = (self.zcl_seq + 1) & 0xFF
        return v

    def mac_capability_flags(self) -> int:
        if self.logical_type == 1:
            # Router: FFD (0x02) | Mains (0x04) | RxOnWhenIdle (0x08) | AllocAddr (0x80)
            return 0x8E
        # Sleepy EndDevice: AllocAddr (0x80)
        return 0x88 if self.rx_on_when_idle else 0x80

    def build_node_descriptor(self) -> bytes:
        # 13-byte NodeDescriptor:
        # byte0: logical_type(0..2)
        # byte1: freq_band = 0x40 (2.4 GHz)
        # byte2: mac_capability_flags
        # bytes3..4: manufacturer_code (u16 LE)
        # byte5: max_buffer_size = 82
        # bytes6..7: max_incoming_transfer_size = 82
        # bytes8..9: server_mask = 0x0000
        # bytes10..11: max_outgoing_transfer_size = 82
        # byte12: descriptor_capability = 0
        return struct.pack(
            "<BBBHBHHHB",
            self.logical_type & 0x07,
            0x40,
            self.mac_capability_flags(),
            self.manufacturer_code,
            82,
            82,
            0x0000,
            82,
            0x00,
        )

    def get_attribute(self, cluster_id: int, attr_id: int) -> Optional[tuple[int, bytes]]:
        if (cluster_id, attr_id) in self.extra_attributes:
            return self.extra_attributes[(cluster_id, attr_id)]
        if cluster_id == 0x0000:  # Basic
            if attr_id == 0x0000:  # ZCLVersion
                return (0x20, bytes([3]))
            if attr_id == 0x0004:  # ManufacturerName (CharString 0x42)
                b = self.manufacturer.encode("utf-8")
                return (0x42, bytes([len(b)]) + b)
            if attr_id == 0x0005:  # ModelIdentifier (CharString 0x42)
                b = self.model.encode("utf-8")
                return (0x42, bytes([len(b)]) + b)
            if attr_id == 0x0007:  # PowerSource (enum8 0x30)
                return (0x30, bytes([0x01 if self.logical_type == 1 else 0x03]))
        if cluster_id == 0x0006 and attr_id == 0x0000:  # OnOff
            return (0x10, bytes([1 if self.on_off_state else 0]))
        return None


# ---------------------------------------------------------------------------
# Async TCP Mock Spinel RCP Server
# ---------------------------------------------------------------------------


class MockSpinelRcpServer:
    """Zero-hardware Spinel IID 1 TCP server + encrypted Zigbee 3.0 peer simulator."""

    def __init__(
        self,
        coordinator_ieee: int = 0x0012_4B00_0000_0001,
        network_key: Optional[bytes] = None,
        pan_id: int = 0x1A62,
        channel: int = 15,
        advertise_energy_scan: bool = False,
        energy_scan_dbm: Optional[dict[int, int]] = None,
        zero_rx_fcs: bool = False,
    ) -> None:
        self.coordinator_ieee = coordinator_ieee
        self.network_key: Optional[bytes] = network_key
        self.pan_id = pan_id
        self.short_addr = 0x0000
        self.channel = channel
        self.tx_power = 8
        self.phy_enabled = False
        self.raw_stream_enabled = False
        self.rx_on_when_idle = True
        self.src_match_enabled = False
        self.src_match_short: set[int] = set()
        self.src_match_ext: set[int] = set()
        self.max_children = 0
        self.advertise_energy_scan = advertise_energy_scan
        self.zero_rx_fcs = zero_rx_fcs
        self.energy_scan_dbm: dict[int, int] = (
            dict(energy_scan_dbm)
            if energy_scan_dbm is not None
            else {ch: (-85 + (ch - 11) * 3) for ch in range(11, 27)}
        )
        self.scan_mask_channels: list[int] = []
        self.scan_period_ms: int = 0
        self.scan_state: int = SPINEL_SCAN_STATE_IDLE

        self.peers: dict[int, VirtualZigbeeDevice] = {}
        self.tx_frames: list[dict[str, Any]] = []
        self.spinel_prop_log: list[tuple[int, Optional[int], bytes]] = []
        self.tx_status_overrides: deque[int] = deque()

        self._server: Optional[asyncio.AbstractServer] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self.port: int = 0

    def add_peer(self, dev: VirtualZigbeeDevice) -> None:
        self.peers[dev.short_addr] = dev

    def set_network_key(self, key: bytes) -> None:
        assert len(key) == 16
        self.network_key = key

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle_client, "127.0.0.1", 0)
        sock = self._server.sockets[0]
        self.port = sock.getsockname()[1]
        return self.port

    async def stop(self) -> None:
        if self._writer is not None:
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except Exception:
                pass
            self._writer = None
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _send_spinel(
        self,
        iid: int,
        tid: int,
        cmd: int,
        prop: Optional[int] = None,
        payload: bytes = b"",
    ) -> None:
        if self._writer is None or self._writer.is_closing():
            return
        frame = encode_spinel_frame(iid, tid, cmd, prop, payload)
        self._writer.write(encode_hdlc(frame))
        await self._writer.drain()

    async def send_rx_psdu(
        self,
        psdu: bytes,
        rssi: int = -42,
        lqi: int = 230,
        zero_fcs: Optional[bool] = None,
    ) -> None:
        """Inject an IEEE 802.15.4 PSDU into zigbee-ncp-host via PROP_STREAM_RAW.

        When ``zero_fcs`` (or ``self.zero_rx_fcs``) is enabled, replaces the
        trailing 2-byte IEEE 802.15.4 FCS with ``0x00, 0x00`` to match real
        Silicon Labs ``SL-OPENTHREAD/2.7.2.0`` hardware-CRC RCP firmware.
        """
        use_zero_fcs = self.zero_rx_fcs if zero_fcs is None else zero_fcs
        if use_zero_fcs and len(psdu) >= 2:
            psdu = psdu[:-2] + b"\x00\x00"
        rx_payload = encode_stream_raw_rx(
            psdu,
            rssi=rssi,
            channel=self.channel,
            lqi=lqi,
        )
        await self._send_spinel(IID_ZIGBEE, 0, CMD_PROP_VALUE_IS, PROP_STREAM_RAW, rx_payload)

    async def send_aps_from_peer(
        self,
        dev: VirtualZigbeeDevice,
        dst_short: int,
        dst_ep: int,
        cluster_id: int,
        profile_id: int,
        src_ep: int,
        aps_payload: bytes,
        delivery_mode: int = 0,
        ack_req: bool = False,
        group_addr: Optional[int] = None,
        nwk_seq: Optional[int] = None,
    ) -> int:
        if self.network_key is None:
            raise RuntimeError("MockSpinelRcpServer.network_key must be set before sending peer frames")
        aps = build_aps_data(
            dst_ep=dst_ep,
            cluster_id=cluster_id,
            profile_id=profile_id,
            src_ep=src_ep,
            aps_counter=dev.next_aps_counter(),
            payload=aps_payload,
            delivery_mode=delivery_mode,
            ack_req=ack_req,
            group_addr=group_addr,
        )
        used_nwk_seq = dev.next_nwk_seq() if nwk_seq is None else (nwk_seq & 0xFF)
        nwk = encrypt_nwk_frame(
            dst_addr=dst_short,
            src_addr=dev.short_addr,
            src_ieee=dev.ieee,
            nwk_seq=used_nwk_seq,
            nwk_fc=dev.next_nwk_fc(),
            network_key=self.network_key,
            aps_payload=aps,
            end_device_initiator=(dev.logical_type == 2 and dev.parent_short is None),
        )
        mac_dst = 0xFFFF if dst_short >= 0xFFF8 else dst_short
        mac_src = dev.parent_short if dev.parent_short is not None else dev.short_addr
        mac = build_mac_data_frame(
            pan_id=self.pan_id,
            dst_short=mac_dst,
            src_short=mac_src,
            seq=dev.next_mac_seq(),
            payload=nwk,
            ack_req=(mac_dst < 0xFFF8),
        )
        await self.send_rx_psdu(mac)
        return used_nwk_seq

    async def inject_device_annce(self, dev: VirtualZigbeeDevice) -> None:
        """Send an encrypted ZDO Device_annce (0x0013) broadcast from ``dev``."""
        zdo_seq = dev.next_zcl_seq()
        payload = struct.pack("<BHQB", zdo_seq, dev.short_addr, dev.ieee, dev.mac_capability_flags())
        await self.send_aps_from_peer(
            dev=dev,
            dst_short=0xFFFD,
            dst_ep=0,
            cluster_id=0x0013,
            profile_id=0x0000,
            src_ep=0,
            aps_payload=payload,
            delivery_mode=2,  # Broadcast
        )

    async def inject_zcl_report(
        self,
        dev: VirtualZigbeeDevice,
        src_ep: int,
        cluster_id: int,
        attr_id: int,
        data_type: int,
        value_bytes: bytes,
        dst_ep: int = 1,
    ) -> None:
        """Send an encrypted ZCL ReportAttributes (0x0A) from ``dev`` to coordinator."""
        # ZCL header: frame_ctrl=0x18 (server-to-client, disable default rsp), seq, cmd=0x0A
        zcl_hdr = struct.pack("<BBB", 0x18, dev.next_zcl_seq(), 0x0A)
        zcl_body = struct.pack("<HB", attr_id, data_type) + value_bytes
        await self.send_aps_from_peer(
            dev=dev,
            dst_short=0x0000,
            dst_ep=dst_ep,
            cluster_id=cluster_id,
            profile_id=0x0104,
            src_ep=src_ep,
            aps_payload=zcl_hdr + zcl_body,
        )

    async def inject_zcl_command(
        self,
        dev: VirtualZigbeeDevice,
        src_ep: int,
        cluster_id: int,
        cmd_id: int,
        payload: bytes = b"",
        dst_ep: int = 1,
        cluster_specific: bool = True,
        direction_to_client: bool = False,
    ) -> None:
        """Send an encrypted ZCL command from ``dev`` to coordinator."""
        fc = (0x01 if cluster_specific else 0x00) | (0x08 if direction_to_client else 0x00) | 0x10
        zcl = struct.pack("<BBB", fc, dev.next_zcl_seq(), cmd_id) + payload
        await self.send_aps_from_peer(
            dev=dev,
            dst_short=0x0000,
            dst_ep=dst_ep,
            cluster_id=cluster_id,
            profile_id=0x0104,
            src_ep=src_ep,
            aps_payload=zcl,
        )

    async def inject_nwk_route_record(
        self,
        src_dev: VirtualZigbeeDevice,
        relays: list[int],
        mac_src_short: Optional[int] = None,
    ) -> None:
        """Send an encrypted NWK Route Record (cmd 0x05) from ``src_dev`` to coordinator."""
        if self.network_key is None:
            raise RuntimeError("MockSpinelRcpServer.network_key must be set before sending Route Record")
        cmd_payload = bytes([0x05, len(relays)]) + b"".join(struct.pack("<H", r) for r in relays)
        mac_src = (
            mac_src_short
            if mac_src_short is not None
            else (relays[-1] if relays else src_dev.short_addr)
        )
        # Zigbee PRO §4.3.1: NWK auxiliary security header is signed by the immediate
        # MAC transmitter (last-hop relay), not the original NWK source.
        signer = self.peers.get(mac_src, src_dev)
        nwk = encrypt_nwk_frame(
            dst_addr=0x0000,
            src_addr=src_dev.short_addr,
            src_ieee=signer.ieee,
            nwk_seq=src_dev.next_nwk_seq(),
            nwk_fc=signer.next_nwk_fc(),
            network_key=self.network_key,
            aps_payload=cmd_payload,
            frame_type=1,  # NWK Command
        )
        mac = build_mac_data_frame(
            pan_id=self.pan_id,
            dst_short=0x0000,
            src_short=mac_src,
            seq=signer.next_mac_seq(),
            payload=nwk,
            ack_req=True,
        )
        await self.send_rx_psdu(mac)

    async def inject_nwk_network_report(
        self,
        src_dev: VirtualZigbeeDevice,
        epid: int,
        pan_ids: list[int],
        report_cmd_id: int = 0x00,
    ) -> None:
        """Send an encrypted NWK Network Report (cmd 0x09) from ``src_dev`` to coordinator."""
        if self.network_key is None:
            raise RuntimeError("MockSpinelRcpServer.network_key must be set before sending Network Report")
        options = ((report_cmd_id & 0x07) << 5) | (len(pan_ids) & 0x1F)
        cmd_payload = (
            struct.pack("<BBQ", 0x09, options, epid)
            + b"".join(struct.pack("<H", p & 0xFFFF) for p in pan_ids)
        )
        nwk = encrypt_nwk_frame(
            dst_addr=0x0000,
            src_addr=src_dev.short_addr,
            src_ieee=src_dev.ieee,
            nwk_seq=src_dev.next_nwk_seq(),
            nwk_fc=src_dev.next_nwk_fc(),
            network_key=self.network_key,
            aps_payload=cmd_payload,
            frame_type=1,  # NWK Command
        )
        mac = build_mac_data_frame(
            pan_id=self.pan_id,
            dst_short=0x0000,
            src_short=src_dev.short_addr,
            seq=src_dev.next_mac_seq(),
            payload=nwk,
            ack_req=True,
        )
        await self.send_rx_psdu(mac)

    async def inject_aps_groupcast(
        self,
        dev: VirtualZigbeeDevice,
        group_id: int,
        src_ep: int,
        cluster_id: int,
        zcl_payload: bytes,
        profile_id: int = 0x0104,
        nwk_seq: Optional[int] = None,
    ) -> int:
        """Send an encrypted inbound APS Groupcast (delivery_mode=3) from ``dev``."""
        return await self.send_aps_from_peer(
            dev=dev,
            dst_short=0xFFFD,
            dst_ep=0,
            cluster_id=cluster_id,
            profile_id=profile_id,
            src_ep=src_ep,
            aps_payload=zcl_payload,
            delivery_mode=3,
            group_addr=group_id,
            nwk_seq=nwk_seq,
        )

    async def inject_aps_broadcast(
        self,
        dev: VirtualZigbeeDevice,
        dst_short: int,
        dst_ep: int,
        src_ep: int,
        cluster_id: int,
        zcl_payload: bytes,
        profile_id: int = 0x0104,
    ) -> None:
        """Send an encrypted inbound APS Broadcast (delivery_mode=2) from ``dev``."""
        await self.send_aps_from_peer(
            dev=dev,
            dst_short=dst_short,
            dst_ep=dst_ep,
            cluster_id=cluster_id,
            profile_id=profile_id,
            src_ep=src_ep,
            aps_payload=zcl_payload,
            delivery_mode=2,
        )

    async def send_sleepy_poll(self, dev: VirtualZigbeeDevice) -> None:
        """Explicitly inject a MAC Data Request (Poll, cmd=0x04) from a sleepy child."""
        if self._writer is None or self._writer.is_closing():
            return
        poll = build_mac_data_request(
            pan_id=self.pan_id,
            dst_short=0x0000,
            src_short=dev.short_addr,
            seq=dev.next_mac_seq(),
        )
        await self.send_rx_psdu(poll)

    async def inject_aps_frag_ack(
        self,
        dev: VirtualZigbeeDevice,
        dst_ep: int,
        cluster_id: int,
        profile_id: int,
        src_ep: int,
        aps_counter: int,
        block_num: int,
        ack_bitfield: int = 0x01,
        key_seq: int = 0,
    ) -> None:
        """Send an encrypted fragmented APS ACK from ``dev`` to the coordinator."""
        if self.network_key is None:
            raise RuntimeError("MockSpinelRcpServer.network_key must be set before sending frag ACK")
        ack_aps = build_aps_frag_ack(
            dst_ep=dst_ep,
            cluster_id=cluster_id,
            profile_id=profile_id,
            src_ep=src_ep,
            aps_counter=aps_counter,
            block_num=block_num,
            ack_bitfield=ack_bitfield,
        )
        ack_nwk = encrypt_nwk_frame(
            dst_addr=0x0000,
            src_addr=dev.short_addr,
            src_ieee=dev.ieee,
            nwk_seq=dev.next_nwk_seq(),
            nwk_fc=dev.next_nwk_fc(),
            network_key=self.network_key,
            aps_payload=ack_aps,
            key_seq=key_seq,
            end_device_initiator=(dev.logical_type == 2 and dev.parent_short is None),
        )
        ack_mac = build_mac_data_frame(
            pan_id=self.pan_id,
            dst_short=0x0000,
            src_short=(dev.parent_short if dev.parent_short is not None else dev.short_addr),
            seq=dev.next_mac_seq(),
            payload=ack_nwk,
        )
        await self.send_rx_psdu(ack_mac)

    async def advertise_radio_caps(self, caps: int = RADIO_CAPS_ACK_TIMEOUT | RADIO_CAPS_ENERGY_SCAN) -> None:
        """Send an unsolicited Spinel PROP_RADIO_CAPS indication to zigbee-ncp-host."""
        await self._send_spinel(IID_ZIGBEE, 0, CMD_PROP_VALUE_IS, PROP_RADIO_CAPS, encode_uint21(caps))

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self._writer = writer
        decoder = HdlcDecoder()
        if self.advertise_energy_scan:
            await self.advertise_radio_caps(RADIO_CAPS_ACK_TIMEOUT | RADIO_CAPS_ENERGY_SCAN)
        try:
            while True:
                chunk = await reader.read(4096)
                if not chunk:
                    break
                for frame in decoder.feed(chunk):
                    await self._handle_spinel_frame(frame)
        except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError):
            pass
        finally:
            if self._writer is writer:
                self._writer = None
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_spinel_frame(self, raw: bytes) -> None:
        iid, tid, cmd, prop, payload = decode_spinel_frame(raw)
        self.spinel_prop_log.append((cmd, prop, payload))

        if cmd == CMD_NOOP:
            await self._send_spinel(iid, tid, CMD_PROP_VALUE_IS, PROP_LAST_STATUS, encode_uint21(SPINEL_STATUS_OK))
            return

        if cmd in (CMD_RESET, CMD_SOFT_RESET_IID):
            status = SPINEL_STATUS_RESET_SOFTWARE if cmd == CMD_SOFT_RESET_IID else SPINEL_STATUS_RESET_POWER_ON
            await self._send_spinel(iid, 0, CMD_PROP_VALUE_IS, PROP_LAST_STATUS, encode_uint21(status))
            return

        if cmd == CMD_PROP_VALUE_GET:
            await self._handle_prop_get(iid, tid, prop)
        elif cmd == CMD_PROP_VALUE_SET:
            await self._handle_prop_set(iid, tid, prop, payload)
        elif cmd == CMD_PROP_VALUE_INSERT:
            await self._handle_prop_insert(iid, tid, prop, payload)
        elif cmd == CMD_PROP_VALUE_REMOVE:
            await self._handle_prop_remove(iid, tid, prop, payload)

    async def _handle_prop_get(self, iid: int, tid: int, prop: Optional[int]) -> None:
        if prop == PROP_PROTOCOL_VERSION:
            val = encode_uint21(4) + encode_uint21(3)
        elif prop == PROP_NCP_VERSION:
            val = b"MOCK-SPINEL-RCP/1.0\x00"
        elif prop == PROP_INTERFACE_TYPE:
            val = encode_uint21(3)
        elif prop == PROP_CAPS:
            val = encode_uint21(1) + encode_uint21(16) + encode_uint21(24)
        elif prop == PROP_HWADDR:
            val = struct.pack(">Q", self.coordinator_ieee)
        elif prop == PROP_PHY_ENABLED:
            val = bytes([1 if self.phy_enabled else 0])
        elif prop == PROP_PHY_CHAN:
            val = bytes([self.channel])
        elif prop == PROP_PHY_TX_POWER:
            val = struct.pack("<b", self.tx_power)
        elif prop == PROP_MAC_15_4_LADDR:
            val = struct.pack(">Q", self.coordinator_ieee)
        elif prop == PROP_MAC_15_4_SADDR:
            val = struct.pack("<H", self.short_addr)
        elif prop == PROP_MAC_15_4_PANID:
            val = struct.pack("<H", self.pan_id)
        elif prop == PROP_MAC_RAW_STREAM_ENABLED:
            val = bytes([1 if self.raw_stream_enabled else 0])
        elif prop == PROP_MAC_RX_ON_WHEN_IDLE:
            val = bytes([1 if self.rx_on_when_idle else 0])
        elif prop == PROP_RADIO_CAPS:
            caps = RADIO_CAPS_ACK_TIMEOUT | (RADIO_CAPS_ENERGY_SCAN if self.advertise_energy_scan else 0)
            val = encode_uint21(caps)
        else:
            await self._send_spinel(
                iid, tid, CMD_PROP_VALUE_IS, PROP_LAST_STATUS, encode_uint21(SPINEL_STATUS_UNIMPLEMENTED)
            )
            return
        await self._send_spinel(iid, tid, CMD_PROP_VALUE_IS, prop, val)

    async def _handle_prop_set(self, iid: int, tid: int, prop: Optional[int], payload: bytes) -> None:
        if prop == PROP_PHY_CHAN and payload:
            self.channel = payload[0]
            if tid:
                await self._send_spinel(iid, tid, CMD_PROP_VALUE_IS, prop, bytes([self.channel]))
        elif prop == PROP_MAC_15_4_PANID and len(payload) >= 2:
            self.pan_id = struct.unpack_from("<H", payload, 0)[0]
            if tid:
                await self._send_spinel(iid, tid, CMD_PROP_VALUE_IS, prop, struct.pack("<H", self.pan_id))
        elif prop == PROP_MAC_15_4_SADDR and len(payload) >= 2:
            self.short_addr = struct.unpack_from("<H", payload, 0)[0]
            if tid:
                await self._send_spinel(iid, tid, CMD_PROP_VALUE_IS, prop, struct.pack("<H", self.short_addr))
        elif prop == PROP_MAC_15_4_LADDR and len(payload) >= 8:
            self.coordinator_ieee = struct.unpack_from(">Q", payload, 0)[0]
            if tid:
                await self._send_spinel(iid, tid, CMD_PROP_VALUE_IS, prop, struct.pack(">Q", self.coordinator_ieee))
        elif prop == PROP_PHY_TX_POWER and payload:
            raw_dbm = struct.unpack_from("<b", payload, 0)[0]
            self.tx_power = max(-20, min(20, raw_dbm))
            await self._send_spinel(iid, tid, CMD_PROP_VALUE_IS, PROP_PHY_TX_POWER, struct.pack("<b", self.tx_power))
        elif prop == PROP_PHY_ENABLED and payload:
            self.phy_enabled = payload[0] != 0
            if tid:
                await self._send_spinel(iid, tid, CMD_PROP_VALUE_IS, prop, bytes([1 if self.phy_enabled else 0]))
        elif prop == PROP_MAC_RAW_STREAM_ENABLED and payload:
            self.raw_stream_enabled = payload[0] != 0
            if tid:
                await self._send_spinel(iid, tid, CMD_PROP_VALUE_IS, prop, bytes([1 if self.raw_stream_enabled else 0]))
        elif prop == PROP_MAC_RX_ON_WHEN_IDLE and payload:
            self.rx_on_when_idle = payload[0] != 0
            if tid:
                await self._send_spinel(iid, tid, CMD_PROP_VALUE_IS, prop, bytes([1 if self.rx_on_when_idle else 0]))
        elif prop == PROP_MAX_CHILDREN and payload:
            self.max_children = payload[0]
        elif prop == PROP_MAC_SRC_MATCH_ENABLED and payload:
            self.src_match_enabled = payload[0] != 0
        elif prop == PROP_MAC_SCAN_MASK:
            self.scan_mask_channels = list(payload)
            if tid:
                await self._send_spinel(iid, tid, CMD_PROP_VALUE_IS, prop, payload)
        elif prop == PROP_MAC_SCAN_PERIOD and len(payload) >= 2:
            self.scan_period_ms = struct.unpack_from("<H", payload, 0)[0]
            if tid:
                await self._send_spinel(iid, tid, CMD_PROP_VALUE_IS, prop, payload[:2])
        elif prop == PROP_MAC_SCAN_STATE and payload:
            self.scan_state = payload[0]
            if tid:
                await self._send_spinel(iid, tid, CMD_PROP_VALUE_IS, prop, bytes([self.scan_state]))
            if self.scan_state == SPINEL_SCAN_STATE_ENERGY and self.advertise_energy_scan:
                for ch in self.scan_mask_channels:
                    dbm = self.energy_scan_dbm.get(ch, -75)
                    await self._send_spinel(
                        iid,
                        0,
                        CMD_PROP_VALUE_IS,
                        PROP_MAC_ENERGY_SCAN_RESULT,
                        struct.pack("<Bb", ch, dbm),
                    )
                self.scan_state = SPINEL_SCAN_STATE_IDLE
                await self._send_spinel(
                    iid,
                    0,
                    CMD_PROP_VALUE_IS,
                    PROP_MAC_SCAN_STATE,
                    bytes([SPINEL_SCAN_STATE_IDLE]),
                )
        elif prop == PROP_STREAM_RAW:
            await self._handle_stream_raw_tx(iid, tid, payload)

    async def _poll_sleepy_peer(self, dev: VirtualZigbeeDevice, delay_s: float = 0.02) -> None:
        await asyncio.sleep(delay_s)
        await self.send_sleepy_poll(dev)

    async def _handle_prop_insert(self, iid: int, tid: int, prop: Optional[int], payload: bytes) -> None:
        if prop == PROP_MAC_SRC_MATCH_SHORT_ENTRIES and len(payload) >= 2:
            short_addr = struct.unpack_from("<H", payload, 0)[0]
            self.src_match_short.add(short_addr)
            dev = self.peers.get(short_addr)
            if dev is not None and not dev.rx_on_when_idle and dev.auto_poll:
                asyncio.create_task(self._poll_sleepy_peer(dev))
        elif prop == PROP_MAC_SRC_MATCH_EXT_ENTRIES and len(payload) >= 8:
            self.src_match_ext.add(struct.unpack_from(">Q", payload, 0)[0])
        if tid:
            await self._send_spinel(iid, tid, CMD_PROP_VALUE_INSERTED, prop, payload)

    async def _handle_prop_remove(self, iid: int, tid: int, prop: Optional[int], payload: bytes) -> None:
        if prop == PROP_MAC_SRC_MATCH_SHORT_ENTRIES and len(payload) >= 2:
            self.src_match_short.discard(struct.unpack_from("<H", payload, 0)[0])
        elif prop == PROP_MAC_SRC_MATCH_EXT_ENTRIES and len(payload) >= 8:
            self.src_match_ext.discard(struct.unpack_from(">Q", payload, 0)[0])
        if tid:
            await self._send_spinel(iid, tid, CMD_PROP_VALUE_REMOVED, prop, payload)

    async def _handle_stream_raw_tx(self, iid: int, tid: int, payload: bytes) -> None:
        psdu, tx_meta = decode_stream_raw_tx(payload)
        mac = parse_mac_data_frame(psdu)
        record: dict[str, Any] = {"psdu": psdu, "tx_meta": tx_meta, "mac": mac}

        # Determine Spinel StreamRaw TX completion status (with optional fault injection).
        tx_status = SPINEL_STATUS_OK
        if self.tx_status_overrides:
            tx_status = self.tx_status_overrides.popleft()
        elif mac is not None:
            mac_dst_dev = self.peers.get(mac.get("dst_addr"))
            if mac_dst_dev is not None and mac_dst_dev.mac_no_ack:
                tx_status = SPINEL_STATUS_NO_ACK
        record["tx_status"] = tx_status

        # OpenThread Spinel StreamRaw TX completion: PROP_LAST_STATUS with 3 bytes
        # (status, frame_pending=0, header_updated=0) so zigbee-ncp's
        # `use_ot_stream_raw_meta` gate accepts it immediately.
        if tid != 0:
            await self._send_spinel(iid, tid, CMD_PROP_VALUE_IS, PROP_LAST_STATUS, bytes([tx_status, 0, 0]))

        if mac is None or self.network_key is None:
            self.tx_frames.append(record)
            return

        nwk = decrypt_nwk_frame(mac["payload"], self.network_key, self.coordinator_ieee)
        record["nwk"] = nwk
        if nwk is None or nwk["frame_type"] != 0:
            self.tx_frames.append(record)
            return

        aps = parse_aps_frame(nwk["payload"])
        record["aps"] = aps
        self.tx_frames.append(record)

        if tx_status != SPINEL_STATUS_OK:
            return

        if aps is None or aps.get("frame_type") != 0:
            return

        dst_short = nwk["dst_addr"]
        if dst_short in self.peers:
            dev = self.peers[dst_short]
            await self._dispatch_peer_aps(dev, nwk, aps)
            # If the coordinator set MAC frame_pending=1 for a sleepy child,
            # send another MAC Data Poll to drain the next queued indirect frame.
            if not dev.rx_on_when_idle and dev.auto_poll and ((mac["fcf"] >> 4) & 1):
                asyncio.create_task(self._poll_sleepy_peer(dev))
        elif dst_short >= 0xFFF8:
            # Broadcast (e.g. Mgmt_Permit_Joining_req) - record only; peers don't unicast-reply to broadcast ZDO
            pass

    async def _dispatch_peer_aps(
        self,
        dev: VirtualZigbeeDevice,
        nwk: dict[str, Any],
        aps: dict[str, Any],
    ) -> None:
        # Fragmented APS Data blocks are handled explicitly by tests (or skipped by default ZCL handler).
        if aps.get("extended_header") and aps.get("fragmentation") in (1, 2):
            return

        # Send APS ACK first if requested
        if aps.get("ack_req") and not dev.drop_aps_ack and self.network_key is not None:
            ack_aps = build_aps_ack(
                dst_ep=aps["src_ep"],
                cluster_id=aps["cluster_id"],
                profile_id=aps["profile_id"],
                src_ep=aps["dst_ep"],
                aps_counter=aps["aps_counter"],
            )
            ack_nwk = encrypt_nwk_frame(
                dst_addr=0x0000,
                src_addr=dev.short_addr,
                src_ieee=dev.ieee,
                nwk_seq=dev.next_nwk_seq(),
                nwk_fc=dev.next_nwk_fc(),
                network_key=self.network_key,
                aps_payload=ack_aps,
                key_seq=nwk.get("key_seq", 0),
                end_device_initiator=(dev.logical_type == 2 and dev.parent_short is None),
            )
            ack_mac = build_mac_data_frame(
                pan_id=self.pan_id,
                dst_short=0x0000,
                src_short=(dev.parent_short if dev.parent_short is not None else dev.short_addr),
                seq=dev.next_mac_seq(),
                payload=ack_nwk,
            )
            await self.send_rx_psdu(ack_mac)

        if aps["profile_id"] == 0x0000 and aps["dst_ep"] == 0:
            await self._handle_peer_zdo(dev, aps["cluster_id"], aps["payload"])
        elif aps["profile_id"] == 0x0104:
            await self._handle_peer_zcl(dev, aps)

    async def _handle_peer_zdo(
        self,
        dev: VirtualZigbeeDevice,
        cluster_id: int,
        zdo_payload: bytes,
    ) -> None:
        if not zdo_payload:
            return
        tsn = zdo_payload[0]

        if cluster_id == 0x0001:  # IEEE_addr_req
            rsp = struct.pack("<BBQH", tsn, 0x00, dev.ieee, dev.short_addr)
            await self.send_aps_from_peer(dev, 0x0000, 0, 0x8001, 0x0000, 0, rsp)
        elif cluster_id == 0x0000:  # NWK_addr_req
            rsp = struct.pack("<BBQH", tsn, 0x00, dev.ieee, dev.short_addr)
            await self.send_aps_from_peer(dev, 0x0000, 0, 0x8000, 0x0000, 0, rsp)
        elif cluster_id == 0x0002:  # Node_Desc_req
            rsp = struct.pack("<BBH", tsn, 0x00, dev.short_addr) + dev.build_node_descriptor()
            await self.send_aps_from_peer(dev, 0x0000, 0, 0x8002, 0x0000, 0, rsp)
        elif cluster_id == 0x0005:  # Active_EP_req
            eps = sorted(dev.endpoints.keys())
            rsp = struct.pack("<BBHB", tsn, 0x00, dev.short_addr, len(eps)) + bytes(eps)
            await self.send_aps_from_peer(dev, 0x0000, 0, 0x8005, 0x0000, 0, rsp)
        elif cluster_id == 0x0004 and len(zdo_payload) >= 4:  # Simple_Desc_req
            ep_id = zdo_payload[3]
            desc = dev.endpoints.get(ep_id)
            if desc is None:
                rsp = struct.pack("<BBHB", tsn, 0x82, dev.short_addr, 0)
            else:
                sd = (
                    struct.pack("<BHHBB", desc.endpoint, desc.profile_id, desc.device_id, desc.device_version, len(desc.in_clusters))
                    + b"".join(struct.pack("<H", c) for c in desc.in_clusters)
                    + struct.pack("<B", len(desc.out_clusters))
                    + b"".join(struct.pack("<H", c) for c in desc.out_clusters)
                )
                rsp = struct.pack("<BBHB", tsn, 0x00, dev.short_addr, len(sd)) + sd
            await self.send_aps_from_peer(dev, 0x0000, 0, 0x8004, 0x0000, 0, rsp)
        elif cluster_id == 0x0021:  # Bind_req
            rsp = struct.pack("<BB", tsn, 0x00)
            await self.send_aps_from_peer(dev, 0x0000, 0, 0x8021, 0x0000, 0, rsp)
        elif cluster_id == 0x0022:  # Unbind_req
            rsp = struct.pack("<BB", tsn, 0x00)
            await self.send_aps_from_peer(dev, 0x0000, 0, 0x8022, 0x0000, 0, rsp)
        elif cluster_id == 0x0031:  # Mgmt_Lqi_req
            rsp = struct.pack("<BBBBB", tsn, 0x00, 0, 0, 0)
            await self.send_aps_from_peer(dev, 0x0000, 0, 0x8031, 0x0000, 0, rsp)
        elif cluster_id == 0x0034:  # Mgmt_Leave_req
            rsp = struct.pack("<BB", tsn, 0x00)
            await self.send_aps_from_peer(dev, 0x0000, 0, 0x8034, 0x0000, 0, rsp)
        elif cluster_id == 0x0036:  # Mgmt_Permit_Joining_req
            rsp = struct.pack("<BB", tsn, 0x00)
            await self.send_aps_from_peer(dev, 0x0000, 0, 0x8036, 0x0000, 0, rsp)

    async def _handle_peer_zcl(
        self,
        dev: VirtualZigbeeDevice,
        aps: dict[str, Any],
    ) -> None:
        zcl = aps["payload"]
        if len(zcl) < 3:
            return
        fc = zcl[0]
        frame_type = fc & 0x03
        manuf_specific = bool((fc >> 2) & 1)
        disable_default_rsp = bool((fc >> 4) & 1)
        pos = 1
        manuf_code = None
        if manuf_specific:
            if len(zcl) < 5:
                return
            manuf_code = struct.unpack_from("<H", zcl, pos)[0]
            pos += 2
        tsn = zcl[pos]
        cmd_id = zcl[pos + 1]
        body = zcl[pos + 2 :]

        cluster_id = aps["cluster_id"]
        src_ep = aps["dst_ep"]
        dst_ep = aps["src_ep"]

        dev.received_zcl_commands.append({
            "endpoint": src_ep,
            "cluster_id": cluster_id,
            "frame_type": frame_type,
            "manuf_code": manuf_code,
            "tsn": tsn,
            "cmd_id": cmd_id,
            "body": body,
        })

        # Global ZCL commands (frame_type == 0)
        rsp_fc = 0x10 | ((fc & 0x08) ^ 0x08)
        if frame_type == 0:
            if cmd_id == 0x00:  # ReadAttributes
                records = bytearray()
                for i in range(0, len(body) - 1, 2):
                    attr_id = struct.unpack_from("<H", body, i)[0]
                    val = dev.get_attribute(cluster_id, attr_id)
                    if val is None:
                        records.extend(struct.pack("<HB", attr_id, 0x86))  # UNSUPPORTED_ATTRIBUTE
                    else:
                        dtype, raw_val = val
                        records.extend(struct.pack("<HBB", attr_id, 0x00, dtype))
                        records.extend(raw_val)
                rsp = struct.pack("<BBB", rsp_fc, tsn, 0x01) + bytes(records)
                await self.send_aps_from_peer(dev, 0x0000, dst_ep, cluster_id, 0x0104, src_ep, rsp)
            elif cmd_id == 0x06:  # ConfigureReporting
                rsp = struct.pack("<BBBB", rsp_fc, tsn, 0x07, 0x00)
                await self.send_aps_from_peer(dev, 0x0000, dst_ep, cluster_id, 0x0104, src_ep, rsp)
            elif not disable_default_rsp:
                rsp = struct.pack("<BBBBB", rsp_fc, tsn, 0x0B, cmd_id, 0x00)
                await self.send_aps_from_peer(dev, 0x0000, dst_ep, cluster_id, 0x0104, src_ep, rsp)
            return

        # Cluster-specific commands (frame_type == 1)
        if frame_type == 1:
            if cluster_id == 0x0006:  # OnOff
                if cmd_id == 0x00:
                    dev.on_off_state = False
                elif cmd_id == 0x01:
                    dev.on_off_state = True
                elif cmd_id == 0x02:
                    dev.on_off_state = not dev.on_off_state
            if not disable_default_rsp:
                rsp = struct.pack("<BBBBB", 0x18, tsn, 0x0B, cmd_id, 0x00)
                await self.send_aps_from_peer(dev, 0x0000, dst_ep, cluster_id, 0x0104, src_ep, rsp)
