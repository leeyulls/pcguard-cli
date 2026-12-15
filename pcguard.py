#!/usr/bin/env python3
"""pcguard - Zero-dependency local folder integrity & junk file auditor CLI."""

import argparse
import hashlib
import json
import sys
from pathlib import Path

JUNK_EXTS = {".tmp", ".temp", ".log", ".bak", ".old", ".dmp"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def build_manifest(root: Path) -> dict[str, dict]:
    manifest = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            manifest[rel] = {"sha256": sha256_file(p), "size": p.stat().st_size}
    return manifest


def cmd_baseline(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    if not root.is_dir():
        print(f"Error: directory not found: {root}", file=sys.stderr)
        return 1
    manifest = build_manifest(root)
    Path(args.output).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Baseline saved: {len(manifest)} files -> {args.output}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    base = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
    curr = build_manifest(root)
    added = [k for k in curr if k not in base]
    missing = [k for k in base if k not in curr]
    modified = [k for k in curr if k in base and curr[k]["sha256"] != base[k]["sha256"]]
    print(f"Verified {len(curr)} files: modified={len(modified)}, added={len(added)}, missing={len(missing)}")
    for label, items in [("MODIFIED", modified), ("ADDED", added), ("MISSING", missing)]:
        for item in items:
            print(f"  [{label}] {item}")
    return 2 if (modified or added or missing) else 0


def cmd_junk_scan(args: argparse.Namespace) -> int:
    root = Path(args.dir).resolve()
    if not root.is_dir():
        print(f"Error: directory not found: {root}", file=sys.stderr)
        return 1
    min_bytes = args.min_mb * 1024 * 1024
    junk, large = [], []
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        size = p.stat().st_size
        if p.suffix.lower() in JUNK_EXTS:
            junk.append((str(p.relative_to(root)), size))
        if size >= min_bytes:
            large.append((str(p.relative_to(root)), size))
    total_junk = sum(s for _, s in junk)
    print(f"Junk files: {len(junk)} ({total_junk / 1024:.1f} KB) | Large files (>={args.min_mb}MB): {len(large)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="pcguard", description="Offline folder integrity & junk auditor")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_base = sub.add_parser("baseline", help="Create SHA-256 baseline JSON")
    p_base.add_argument("dir")
    p_base.add_argument("-o", "--output", default="pcguard_baseline.json")

    p_ver = sub.add_parser("verify", help="Verify folder against baseline JSON")
    p_ver.add_argument("dir")
    p_ver.add_argument("-b", "--baseline", required=True)

    p_junk = sub.add_parser("junk-scan", help="Read-only scan for temp/log/large files")
    p_junk.add_argument("dir")
    p_junk.add_argument("--min-mb", type=int, default=50)

    args = parser.parse_args()
    return {"baseline": cmd_baseline, "verify": cmd_verify, "junk-scan": cmd_junk_scan}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
