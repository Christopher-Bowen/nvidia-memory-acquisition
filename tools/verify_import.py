#!/usr/bin/env python3
"""Verify imported file hashes without needing the original research checkout."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    doc = json.loads((ROOT / "provenance/import.json").read_text())
    problems = []
    seen = set()
    for item in doc["files"]:
        rel = Path(item["path"])
        if rel.is_absolute() or ".." in rel.parts or item["path"] in seen:
            problems.append(f"invalid or duplicate path: {rel}")
            continue
        seen.add(item["path"])
        path = ROOT / rel
        if not path.is_file() or path.is_symlink():
            problems.append(f"missing or non-regular import: {rel}")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != item["sha256"]:
            problems.append(f"changed import: {rel}")
    for problem in problems:
        print(problem)
    if not problems:
        print(f"Verified {len(seen)} imported files against provenance/import.json")
    return bool(problems)


if __name__ == "__main__":
    raise SystemExit(main())
