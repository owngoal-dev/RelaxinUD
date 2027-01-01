#!/usr/bin/env python3
"""Fail when vendored files drift from Vendor/provenance.json or its integration invariants.

usage: check-vendor-provenance.py [source-root]
"""

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parents[2]).resolve()
MANIFEST = ROOT / "Vendor/provenance.json"
errors = []


def fail(message):
    errors.append(message)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def tree_hash(base):
    digest = hashlib.sha256()
    for path in sorted(item for item in base.rglob("*") if item.is_file()):
        digest.update(path.relative_to(base).as_posix().encode() + b"\0")
        digest.update(path.read_bytes() + b"\0")
    return digest.hexdigest()


def check_manifest():
    try:
        data = json.loads(MANIFEST.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"{MANIFEST.relative_to(ROOT)}: cannot read manifest: {exc}")
        return
    for component, entry in sorted(data.items()):
        if not isinstance(entry, dict):
            fail(f"{MANIFEST.relative_to(ROOT)}: {component} must be an object")
            continue
        for key in ("upstream", "revision"):
            if not isinstance(entry.get(key), str) or not entry[key].strip():
                fail(f"{MANIFEST.relative_to(ROOT)}: {component}.{key} is missing")
        for relative, expected in sorted(entry.get("files", {}).items()):
            path = ROOT / relative
            if not path.is_file():
                fail(f"{relative}: missing vendored file")
            elif sha256(path) != expected:
                fail(f"{relative}: SHA-256 does not match Vendor/provenance.json")
        for relative, expected in sorted(entry.get("trees", {}).items()):
            path = ROOT / relative
            if not path.is_dir():
                fail(f"{relative}: missing vendored tree")
            elif tree_hash(path) != expected:
                fail(f"{relative}: vendored tree changed from Vendor/provenance.json")


def check_ellekit_sums():
    sums = ROOT / "Vendor/ElleKit/SHA256SUMS"
    if not sums.is_file():
        fail("Vendor/ElleKit/SHA256SUMS is missing")
        return
    lines = [line.strip() for line in sums.read_text().splitlines() if line.strip()]
    if len(lines) != 1:
        fail("Vendor/ElleKit/SHA256SUMS must contain exactly one entry")
        return
    expected, relative = lines[0].split(None, 1)
    relative = relative.lstrip("*")
    path = ROOT / "Vendor/ElleKit" / relative
    if not path.is_file():
        fail(f"Vendor/ElleKit/SHA256SUMS points at a missing file: {relative}")
    elif sha256(path) != expected:
        fail(f"Vendor/ElleKit/SHA256SUMS does not match {relative}")


def check_patch_invariants():
    litext = ROOT / "Vendor/Litext"
    for path in sorted(litext.rglob("*")):
        if path.suffix == ".xcstrings":
            fail(f"{path.relative_to(ROOT)}: Litext must not ship string catalogs")
        if path.is_file() and path.suffix == ".swift":
            text = path.read_text(errors="replace")
            if re.search(r"^import\s+SwiftUI\b", text, re.M):
                fail(f"{path.relative_to(ROOT)}: Litext must not import SwiftUI unconditionally")
            if re.search(r":\s*(?:some\s+)?View\b|\bsome\s+View\b", text):
                fail(f"{path.relative_to(ROOT)}: Litext must not define a SwiftUI View")
    partial = ROOT / "Vendor/partial"
    for path in sorted(partial.rglob("*")):
        if path.is_file() and path.suffix in (".m", ".h"):
            text = path.read_text(errors="replace")
            if re.search(r"\bNSLog\s*\(", text):
                fail(f"{path.relative_to(ROOT)}: partial debug NSLog must stay disabled")


def main():
    check_manifest()
    check_ellekit_sums()
    check_patch_invariants()
    for message in errors:
        print(f"error: {message}", file=sys.stderr)
    if errors:
        sys.exit(1)
    print("Vendor provenance check passed")


main()
