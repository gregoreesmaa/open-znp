#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Independent Wireshark (tshark) cross-dissector verification harness for open-znp.

Generates a synthetic IEEE 802.15.4 + Zigbee PRO / ZGP / Touchlink PCAP corpus
using `gen_tshark_corpus` (or verifies a supplied `--pcap`), dissects and decrypts
every frame with Wireshark's independent `tshark` dissectors, verifies all 28
corpus frames across all 9 protocol families, and executes a negative 1-byte
corruption self-check so the validator cannot pass vacuously.

Supports native `tshark` on PATH (GitHub Actions / Linux) with automatic fallback
to Docker image `open-multipan-tshark:latest` when `tshark` is not installed locally.
"""

from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

DOCKER_IMAGE = "open-multipan-tshark:latest"

TSHARK_KEY_OPTS = [
    "-o",
    'uat:zigbee_pc_keys:"5A:69:67:42:65:65:41:6C:6C:69:61:6E:63:65:30:39","Normal","TC"',
    "-o",
    'uat:zigbee_pc_keys:"01:03:05:07:09:0B:0D:0F:00:02:04:06:08:0A:0C:0D","Normal","NWK"',
    "-o",
    'uat:zigbee_gp_keys:"C0:C1:C2:C3:C4:C5:C6:C7:C8:C9:CA:CB:CC:CD:CE:CF","Normal","GP"',
]

TSHARK_FIELDS = [
    "frame.number",
    "wpan.fcs_ok",
    "_ws.malformed",
    "_ws.expert.severity",
    "_ws.expert.message",
    "zbee_sec.encrypted_payload",
    "frame.protocols",
    "zbee_nwk.dst",
    "zbee_nwk.src_route",
    "zbee_nwk.cmd.id",
    "zbee_aps.type",
    "zbee_aps.delivery",
    "zbee_aps.cmd.id",
    "zbee_aps.cluster",
    "zbee_aps.zdp_cluster",
    "zbee_aps.fragmentation",
    "zbee_aps.block",
    "zbee_aps.block_acks",
    "zbee_zcl.cmd.id",
    "zbee_zcl_general.onoff.cmd.srv_rx.id",
    "zbee_zcl_general.touchlink.rx_cmd_id",
    "zbee_zcl_general.touchlink.tx_cmd_id",
    "zbee_nwk_gp.command_id",
]

# Expected per-frame dissection assertions for the 28-frame corpus covering all 9 families.
# Each tuple: (frame_number, label, required_protocols_substring, expected_field_values)
EXPECTED_CORPUS: List[Tuple[int, str, str, Dict[str, str]]] = [
    # Family 1: NWK-encrypted APS unicast ZCL On/Off command
    (
        1,
        "F1: NWK-encrypted APS unicast ZCL On/Off On",
        "wpan:zbee_nwk:zbee_aps:zbee_zcl",
        {
            "zbee_aps.type": "0x00",
            "zbee_aps.cluster": "0x0006",
            "zbee_zcl_general.onoff.cmd.srv_rx.id": "0x01",
        },
    ),
    # Family 2: 3-hop source-routed NWK-encrypted unicast
    (
        2,
        "F2: 3-hop source-routed NWK-encrypted unicast ZCL Off",
        "wpan:zbee_nwk:zbee_aps:zbee_zcl",
        {
            "zbee_nwk.src_route": "True",
            "zbee_aps.cluster": "0x0006",
            "zbee_zcl_general.onoff.cmd.srv_rx.id": "0x00",
        },
    ),
    # Family 3: NWK-encrypted groupcast & broadcast (0xFFFC)
    (
        3,
        "F3a: NWK-encrypted APS Groupcast ZCL On/Off Toggle",
        "wpan:zbee_nwk:zbee_aps:zbee_zcl",
        {
            "zbee_nwk.dst": "0xfffc",
            "zbee_aps.delivery": "0x03",
            "zbee_aps.cluster": "0x0006",
            "zbee_zcl_general.onoff.cmd.srv_rx.id": "0x02",
        },
    ),
    (
        4,
        "F3b: NWK-encrypted Broadcast (0xFFFC) ZDO Mgmt_Permit_Joining_req",
        "wpan:zbee_nwk:zbee_aps:zbee_zdp",
        {
            "zbee_nwk.dst": "0xfffc",
            "zbee_aps.delivery": "0x02",
            "zbee_aps.zdp_cluster": "0x0036",
        },
    ),
    # Family 4: NWK commands
    (5, "F4a: NWK Link Status (0x08)", "wpan:zbee_nwk", {"zbee_nwk.cmd.id": "0x08"}),
    (6, "F4b: NWK MTORR / Route Request (0x01)", "wpan:zbee_nwk", {"zbee_nwk.cmd.id": "0x01"}),
    (7, "F4c: NWK Route Record (0x05)", "wpan:zbee_nwk", {"zbee_nwk.cmd.id": "0x05"}),
    (8, "F4d: NWK Network Update (0x0A)", "wpan:zbee_nwk", {"zbee_nwk.cmd.id": "0x0a"}),
    (9, "F4e: NWK Leave (0x04)", "wpan:zbee_nwk", {"zbee_nwk.cmd.id": "0x04"}),
    (
        10,
        "F4f: NWK End Device Timeout Rsp (0x0C)",
        "wpan:zbee_nwk",
        {"zbee_nwk.cmd.id": "0x0c"},
    ),
    # Family 5: APS-encrypted Transport-Key(NWK) under ZigBeeAlliance09 KTK + Switch-Key broadcast
    (
        11,
        "F5a: APS-encrypted Transport-Key(NWK) under ZigBeeAlliance09 KTK",
        "wpan:zbee_nwk:zbee_aps",
        {"zbee_aps.type": "0x01", "zbee_aps.cmd.id": "0x05"},
    ),
    (
        12,
        "F5b: NWK-encrypted APS Switch-Key broadcast",
        "wpan:zbee_nwk:zbee_aps",
        {"zbee_aps.type": "0x01", "zbee_aps.cmd.id": "0x09"},
    ),
    # Family 6: APS-fragmented unicast block 0 (0x01) + block 1 (0x02) + Fragmented APS ACK
    (
        13,
        "F6a: APS-fragmented unicast Block 0 (0x01)",
        "wpan:zbee_nwk:zbee_aps",
        {
            "zbee_aps.type": "0x00",
            "zbee_aps.cluster": "0x0006",
            "zbee_aps.fragmentation": "0x01",
            "zbee_aps.block": "0",
        },
    ),
    (
        14,
        "F6b: APS-fragmented unicast Block 1 (0x02)",
        "wpan:zbee_nwk:zbee_aps",
        {
            "zbee_aps.type": "0x00",
            "zbee_aps.cluster": "0x0006",
            "zbee_aps.fragmentation": "0x02",
            "zbee_aps.block": "1",
        },
    ),
    (
        15,
        "F6c: Fragmented APS ACK (blocks 0 & 1)",
        "wpan:zbee_nwk:zbee_aps",
        {
            "zbee_aps.type": "0x02",
            "zbee_aps.cluster": "0x0006",
            "zbee_aps.fragmentation": "0x01",
            "zbee_aps.block": "0",
            "zbee_aps.block_acks": "0x03",
        },
    ),
    # Family 7: Zigbee Green Power (14-0563)
    (
        16,
        "F7a: ZGP AppID=0 SecLevel 2 (MIC-32) Recall Scene 0 (0x10)",
        "wpan:zbee_nwk_gp",
        {"zbee_nwk_gp.command_id": "0x10"},
    ),
    (
        17,
        "F7b: ZGP AppID=0 SecLevel 3 (ENC-MIC-32) Toggle (0x22)",
        "wpan:zbee_nwk_gp",
        {"zbee_nwk_gp.command_id": "0x22"},
    ),
    (
        18,
        "F7c: ZGP AppID=2 FromGPD SecLevel 3 On (0x21)",
        "wpan:zbee_nwk_gp",
        {"zbee_nwk_gp.command_id": "0x21"},
    ),
    # Family 8: Touchlink / Inter-PAN (11-0037)
    (
        19,
        "F8a: Touchlink Scan Request (0x00)",
        "wpan:zbee_nwk:zbee_aps:zbee_zcl",
        {
            "zbee_aps.type": "0x03",
            "zbee_aps.cluster": "0x1000",
            "zbee_zcl_general.touchlink.rx_cmd_id": "0x00",
        },
    ),
    (
        20,
        "F8b: Touchlink Scan Response (0x01)",
        "wpan:zbee_nwk:zbee_aps:zbee_zcl",
        {
            "zbee_aps.type": "0x03",
            "zbee_aps.cluster": "0x1000",
            "zbee_zcl_general.touchlink.tx_cmd_id": "0x01",
        },
    ),
    (
        21,
        "F8c: Touchlink Identify Request (0x06)",
        "wpan:zbee_nwk:zbee_aps:zbee_zcl",
        {
            "zbee_aps.type": "0x03",
            "zbee_aps.cluster": "0x1000",
            "zbee_zcl_general.touchlink.rx_cmd_id": "0x06",
        },
    ),
    (
        22,
        "F8d: Touchlink Reset to Factory New Request (0x07)",
        "wpan:zbee_nwk:zbee_aps:zbee_zcl",
        {
            "zbee_aps.type": "0x03",
            "zbee_aps.cluster": "0x1000",
            "zbee_zcl_general.touchlink.rx_cmd_id": "0x07",
        },
    ),
    (
        23,
        "F8e: Inter-PAN Groupcast (APS FCF 0x0F)",
        "wpan:zbee_nwk:zbee_aps:zbee_zcl",
        {
            "zbee_aps.type": "0x03",
            "zbee_aps.delivery": "0x03",
            "zbee_aps.cluster": "0x0006",
            "zbee_zcl_general.onoff.cmd.srv_rx.id": "0x01",
        },
    ),
    # Family 9: Vendor / edge-case frames (QUIRK-10)
    (
        24,
        "F9a: NWK Network Status (0x03) Address Conflict (0x0D) broadcast",
        "wpan:zbee_nwk",
        {
            "zbee_nwk.dst": "0xfffc",
            "zbee_nwk.cmd.id": "0x03",
        },
    ),
    (
        25,
        "F9b: NWK Network Status (0x03) Source Route Failure (0x0B)",
        "wpan:zbee_nwk",
        {
            "zbee_nwk.dst": "0x0000",
            "zbee_nwk.cmd.id": "0x03",
        },
    ),
    (
        26,
        "F9c: NWK Rejoin Response (0x07) NWK-secured",
        "wpan:zbee_nwk",
        {
            "zbee_nwk.cmd.id": "0x07",
        },
    ),
    (
        27,
        "F9d: ZDO Match_Desc_req (0x0006) for Legrand 0xFC01",
        "wpan:zbee_nwk:zbee_aps:zbee_zdp",
        {
            "zbee_nwk.dst": "0xfffd",
            "zbee_aps.delivery": "0x02",
            "zbee_aps.zdp_cluster": "0x0006",
        },
    ),
    (
        28,
        "F9e: ZGP Commissioning (0xE0) GPDF (AppID=0, SecLevel=0)",
        "wpan:zbee_nwk_gp",
        {
            "zbee_nwk_gp.command_id": "0xe0",
        },
    ),
]


def detect_tshark_backend() -> Tuple[str, str]:
    """Return ('native', version) or ('docker', version)."""
    native = shutil.which("tshark")
    if native:
        proc = subprocess.run(
            [native, "--version"],
            capture_output=True,
            text=True,
            check=True,
        )
        first_line = proc.stdout.splitlines()[0] if proc.stdout else "tshark (native)"
        return ("native", first_line)

    docker = shutil.which("docker")
    if not docker:
        raise RuntimeError(
            "Neither native `tshark` nor `docker` found on PATH. "
            "Install tshark or build Docker image open-multipan-tshark:latest."
        )
    proc = subprocess.run(
        [docker, "run", "--rm", "--entrypoint", "tshark", DOCKER_IMAGE, "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    first_line = proc.stdout.splitlines()[0] if proc.stdout else f"docker:{DOCKER_IMAGE}"
    return ("docker", first_line)


def run_tshark(pcap_path: Path, backend: str) -> List[Dict[str, str]]:
    """Run tshark over `pcap_path` and parse tab/pipe-separated field rows."""
    field_args: List[str] = []
    for f in TSHARK_FIELDS:
        field_args.extend(["-e", f])

    common_args = [
        *TSHARK_KEY_OPTS,
        "-T",
        "fields",
        "-E",
        "separator=|",
        *field_args,
    ]

    if backend == "native":
        cmd = ["tshark", "-r", str(pcap_path), *common_args]
        proc = subprocess.run(cmd, capture_output=True, text=True)
    else:
        # Stream PCAP over stdin (`-r -`) so Docker works from any temp directory
        # on Windows/macOS/Linux without requiring host bind-mount permissions.
        cmd = [
            "docker",
            "run",
            "--rm",
            "-i",
            "--entrypoint",
            "tshark",
            DOCKER_IMAGE,
            "-r",
            "-",
            *common_args,
        ]
        pcap_bytes = pcap_path.read_bytes()
        raw_proc = subprocess.run(cmd, input=pcap_bytes, capture_output=True)
        proc = subprocess.CompletedProcess(
            args=cmd,
            returncode=raw_proc.returncode,
            stdout=raw_proc.stdout.decode("utf-8", errors="replace"),
            stderr=raw_proc.stderr.decode("utf-8", errors="replace"),
        )
    if proc.returncode != 0:
        raise RuntimeError(
            f"tshark exited with code {proc.returncode}:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )

    rows: List[Dict[str, str]] = []
    for raw_line in proc.stdout.splitlines():
        line = raw_line.rstrip("\r\n")
        if not line:
            continue
        parts = line.split("|")
        if len(parts) < len(TSHARK_FIELDS):
            parts.extend([""] * (len(TSHARK_FIELDS) - len(parts)))
        rows.append(dict(zip(TSHARK_FIELDS, parts)))
    return rows


def max_expert_severity(severity_field: str) -> int:
    if not severity_field:
        return 0
    vals: List[int] = []
    for tok in severity_field.split(","):
        tok = tok.strip()
        if not tok:
            continue
        try:
            vals.append(int(tok, 0))
        except ValueError:
            vals.append(8388608)
    return max(vals) if vals else 0


def validate_rows(
    rows: List[Dict[str, str]], check_corpus_expectations: bool = True
) -> List[str]:
    """Validate dissected rows. Returns a list of human-readable failure messages."""
    errors: List[str] = []
    if not rows:
        return ["tshark returned 0 frames"]

    # Universal per-frame checks
    for row in rows:
        fnum = row.get("frame.number", "?")
        if row.get("wpan.fcs_ok") != "True":
            errors.append(f"frame {fnum}: wpan.fcs_ok={row.get('wpan.fcs_ok')!r} (expected 'True')")
        if row.get("_ws.malformed"):
            errors.append(f"frame {fnum}: _ws.malformed={row.get('_ws.malformed')!r}")
        sev = max_expert_severity(row.get("_ws.expert.severity", ""))
        if sev >= 8388608:
            errors.append(
                f"frame {fnum}: _ws.expert.severity={sev} >= PI_ERROR "
                f"(msg={row.get('_ws.expert.message')!r})"
            )
        if row.get("zbee_sec.encrypted_payload"):
            errors.append(
                f"frame {fnum}: zbee_sec.encrypted_payload is non-empty "
                f"(frame failed to decrypt in Wireshark)"
            )

    if check_corpus_expectations:
        if len(rows) != len(EXPECTED_CORPUS):
            errors.append(
                f"expected {len(EXPECTED_CORPUS)} corpus frames, got {len(rows)}"
            )
        by_num = {int(r["frame.number"]): r for r in rows if r.get("frame.number", "").isdigit()}
        for fnum, label, expected_proto, expected_fields in EXPECTED_CORPUS:
            row = by_num.get(fnum)
            if row is None:
                errors.append(f"frame {fnum} ({label}): missing from tshark output")
                continue
            protos = row.get("frame.protocols", "")
            if expected_proto not in protos:
                errors.append(
                    f"frame {fnum} ({label}): frame.protocols={protos!r} "
                    f"missing expected stack {expected_proto!r}"
                )
            for field, exp_val in expected_fields.items():
                actual = row.get(field, "").lower()
                if actual != exp_val.lower():
                    errors.append(
                        f"frame {fnum} ({label}): {field}={row.get(field)!r} "
                        f"(expected {exp_val!r})"
                    )

    return errors


def run_negative_self_check(
    pcap_path: Path, backend: str, check_corpus_expectations: bool = True
) -> None:
    """Corrupt 1 byte of the first packet in a temp copy and verify tshark catches it."""
    data = bytearray(pcap_path.read_bytes())
    # PCAP global header is 24 bytes, first packet record header is 16 bytes -> payload at offset 40.
    if len(data) < 56:
        raise RuntimeError("PCAP too small for negative self-check")
    incl_len = struct.unpack_from("<I", data, 32)[0]
    if incl_len < 10 or 40 + incl_len > len(data):
        raise RuntimeError(f"Unexpected first packet incl_len={incl_len}")
    # Flip 1 bit in the middle of the first frame (corrupts both FCS and CCM* ciphertext/AAD).
    corrupt_offset = 40 + (incl_len // 2)
    data[corrupt_offset] ^= 0x01

    with tempfile.TemporaryDirectory(prefix="tshark_neg_") as tmpdir:
        bad_pcap = Path(tmpdir) / "corrupted.pcap"
        bad_pcap.write_bytes(data)
        bad_rows = run_tshark(bad_pcap, backend)
        bad_errors = validate_rows(
            bad_rows, check_corpus_expectations=check_corpus_expectations
        )
        if not bad_errors:
            raise RuntimeError(
                "NEGATIVE SELF-CHECK FAILED: 1-byte corrupted PCAP was NOT caught by validator!"
            )
        print(
            f"[PASS] Negative self-check caught 1-byte corruption "
            f"({len(bad_errors)} error(s), e.g.: {bad_errors[0]})"
        )


def generate_corpus(repo_root: Path, out_pcap: Path) -> None:
    cmd = [
        "cargo",
        "run",
        "-p",
        "zigbee-host",
        "--example",
        "gen_tshark_corpus",
        "--",
        str(out_pcap),
    ]
    proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"cargo run gen_tshark_corpus failed (exit {proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    if proc.stdout.strip():
        print(proc.stdout.strip())


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify open-znp OTA frames with Wireshark (tshark)."
    )
    parser.add_argument(
        "--pcap",
        type=Path,
        default=None,
        help="Path to an existing DLT 195 PCAP to verify (skips cargo run).",
    )
    parser.add_argument(
        "--no-corpus-check",
        action="store_true",
        help="Only run universal FCS/malformed/PI_ERROR/decryption checks (for custom PCAPs).",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    backend, version = detect_tshark_backend()
    print(f"Using tshark backend={backend}: {version}")

    if args.pcap is not None:
        pcap_path = args.pcap.resolve()
        if not pcap_path.is_file():
            print(f"ERROR: PCAP file not found: {pcap_path}", file=sys.stderr)
            return 2
        rows = run_tshark(pcap_path, backend)
        errors = validate_rows(rows, check_corpus_expectations=not args.no_corpus_check)
        if errors:
            for e in errors:
                print(f"FAIL: {e}", file=sys.stderr)
            return 1
        print(f"[PASS] Verified {len(rows)} frames in {pcap_path} with 0 errors")
        run_negative_self_check(
            pcap_path, backend, check_corpus_expectations=not args.no_corpus_check
        )
        return 0

    with tempfile.TemporaryDirectory(prefix="open_znp_tshark_") as tmpdir:
        tmp_pcap = Path(tmpdir) / "open_znp_corpus.pcap"
        generate_corpus(repo_root, tmp_pcap)
        rows = run_tshark(tmp_pcap, backend)
        errors = validate_rows(rows, check_corpus_expectations=True)
        if errors:
            for e in errors:
                print(f"FAIL: {e}", file=sys.stderr)
            return 1
        for fnum, label, _, _ in EXPECTED_CORPUS:
            print(f"  [OK] Frame {fnum:2d}: {label}")
        print(f"[PASS] Verified {len(rows)}/{len(EXPECTED_CORPUS)} corpus frames with 0 errors")
        run_negative_self_check(tmp_pcap, backend)
    return 0


if __name__ == "__main__":
    sys.exit(main())
