#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Zero-dependency Cargo license gate for open-znp.

Runs `cargo metadata --all-features --locked --format-version 1` across the
root workspace and standalone firmware shim manifests, verifying that every
resolved package declares an SPDX license expression satisfiable strictly by
the allowlisted permissive licenses (and rejecting empty or custom licenses).
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ALLOWLIST = frozenset(
    {
        "MIT",
        "Apache-2.0",
        "BSD-3-Clause",
        "BSD-2-Clause",
        "Zlib",
        "ISC",
    }
)

MANIFESTS = (
    "Cargo.toml",
    "firmware/esp32s3-zigbee-ncp-shim/Cargo.toml",
    "firmware/efr32-zigbee-ncp-shim/Cargo.toml",
)

TOKEN_RE = re.compile(r"\s*(\(|\)|/|[^\s()/]+)\s*")


class SpdxParseError(ValueError):
    """Raised when an SPDX license expression cannot be parsed."""


class SpdxParser:
    """Minimal recursive-descent evaluator for SPDX license expressions."""

    def __init__(self, expression: str, allowlist: frozenset[str]) -> None:
        self.tokens = TOKEN_RE.findall(expression)
        if not self.tokens:
            raise SpdxParseError("empty license expression")
        # Verify tokenization consumed the entire string (no stray syntax).
        if "".join(self.tokens) != re.sub(r"\s+", "", expression):
            raise SpdxParseError(f"invalid characters in expression: {expression!r}")
        self.pos = 0
        self.allowlist = allowlist

    def peek(self) -> str | None:
        if self.pos < len(self.tokens):
            return self.tokens[self.pos]
        return None

    def consume(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def evaluate(self) -> bool:
        result = self._parse_or()
        if self.pos != len(self.tokens):
            raise SpdxParseError(
                f"unexpected token {self.tokens[self.pos]!r} at position {self.pos}"
            )
        return result

    def _parse_or(self) -> bool:
        val = self._parse_and()
        while self.peek() in ("OR", "/"):
            self.consume()
            rhs = self._parse_and()
            val = val or rhs
        return val

    def _parse_and(self) -> bool:
        val = self._parse_atom()
        while self.peek() == "AND":
            self.consume()
            rhs = self._parse_atom()
            val = val and rhs
        return val

    def _parse_atom(self) -> bool:
        tok = self.peek()
        if tok is None:
            raise SpdxParseError("unexpected end of license expression")
        if tok == "(":
            self.consume()
            val = self._parse_or()
            if self.peek() != ")":
                raise SpdxParseError("missing closing parenthesis")
            self.consume()
            return val
        if tok in (")", "OR", "AND", "WITH", "/"):
            raise SpdxParseError(f"unexpected operator {tok!r}")
        lic_id = self.consume()
        if self.peek() == "WITH":
            self.consume()
            exc = self.peek()
            if exc is None or exc in ("(", ")", "OR", "AND", "WITH", "/"):
                raise SpdxParseError("missing exception identifier after WITH")
            exc_id = self.consume()
            return f"{lic_id} WITH {exc_id}" in self.allowlist
        return lic_id in self.allowlist


def is_license_allowed(expression: str) -> tuple[bool, str | None]:
    """Return (allowed, error_detail) for an SPDX expression."""
    expr = expression.strip()
    if not expr:
        return False, "empty license field"
    try:
        parser = SpdxParser(expr, ALLOWLIST)
        return parser.evaluate(), None
    except SpdxParseError as exc:
        return False, f"unparseable SPDX expression ({exc})"


def check_manifest(repo_root: Path, rel_manifest: str) -> tuple[int, list[str]]:
    manifest_path = repo_root / rel_manifest
    if not manifest_path.is_file():
        return 0, [f"{rel_manifest}: manifest file not found"]

    cmd = [
        "cargo",
        "metadata",
        "--all-features",
        "--locked",
        "--format-version",
        "1",
        "--manifest-path",
        str(manifest_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        err = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        return 0, [f"{rel_manifest}: cargo metadata failed: {err}"]

    data = json.loads(proc.stdout)
    packages = data.get("packages", [])
    failures: list[str] = []

    for pkg in packages:
        name = pkg.get("name", "<unknown>")
        version = pkg.get("version", "<unknown>")
        lic = pkg.get("license")
        lic_file = pkg.get("license_file")

        if not lic or not str(lic).strip():
            reason = (
                f"custom license_file={lic_file!r} without SPDX license field"
                if lic_file
                else "missing/empty license field"
            )
            failures.append(f"{rel_manifest}: {name} {version}: {reason}")
            continue

        allowed, err = is_license_allowed(str(lic))
        if not allowed:
            detail = err or f"license {lic!r} is not satisfied by allowlist"
            failures.append(f"{rel_manifest}: {name} {version}: {detail}")

    return len(packages), failures


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    total_packages = 0
    all_failures: list[str] = []

    for rel_manifest in MANIFESTS:
        count, failures = check_manifest(repo_root, rel_manifest)
        total_packages += count
        all_failures.extend(failures)

    if all_failures:
        print("License check FAILED:", file=sys.stderr)
        for item in all_failures:
            print(f"  - {item}", file=sys.stderr)
        print(
            f"Allowed licenses: {', '.join(sorted(ALLOWLIST))}",
            file=sys.stderr,
        )
        return 1

    print(
        f"License check PASSED: {total_packages} package entries verified across "
        f"{len(MANIFESTS)} manifests ({', '.join(sorted(ALLOWLIST))})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
