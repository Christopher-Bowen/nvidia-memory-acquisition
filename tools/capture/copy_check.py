#!/usr/bin/env python3
"""The copy of a sealed session, file by file against the original (G4, R-b A-M2; the runbook's hole check before).

    python3 tools/capture/copy_check.py <the session directory> <its copy>

Read only. For every file the seal's SHA256SUMS names, and session.json and session.log beside it, prints one line:
the copy's size against the original's, its allocated bytes and its first hole, then a verdict:

    dense    the size is the original's and the file has no hole
    HOLES    a hole: a hole reads as zeros, so the seal's sha256 still matches, but the map's acquisition gate reads a
             hole in a VRAM image as memory not acquired (B6, 2026-10-28)
    SIZE     not the original's size (a copy cut short: D full, or reset mid-copy)
    MISSING  not in the copy
    ERROR    the copy's file could not be read (the reason follows)

and a last line `N files: all dense` or `N files: K not dense`. Any line but "dense": stop. Sizes are compared with the
original (`stat`), never read from the copy alone: a truncated copy has no hole and read "dense" under the old check.
Exit status is 0 when every checked file is dense and has the expected size, 1 when any file fails a check,
and 2 for incorrect command-line arguments. The per-file lines explain each verdict.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

SIDE = ("session.json", "session.log")          # not in the seal (custody.note), copied with it


def names(session: Path) -> list[str]:
    out = []
    for line in (session / "SHA256SUMS").read_text().splitlines():
        _h, sep, name = line.partition("  ")
        if sep and name:
            out.append(name)
    return out + ["SHA256SUMS"] + [n for n in SIDE if (session / n).is_file()]


def check(session: Path, copy: Path) -> list[tuple[str, str]]:
    """(file, its line) for every file, in SHA256SUMS order; the line ends in the verdict."""
    rows = []
    for n in names(session):
        try:
            want = (session / n).stat().st_size
        except OSError as e:
            rows.append((n, f"{n}: the original -> ERROR {e.strerror or e}"))
            continue
        p = copy / n
        if not p.is_file():
            rows.append((n, f"{n}: original {want} -> MISSING"))
            continue
        try:
            st = p.stat()
            if st.st_size == 0:          # SEEK_HOLE at offset 0 of an empty file is ENXIO: nothing to hold a hole
                hole = 0
            else:
                with open(p, "rb") as f:
                    hole = os.lseek(f.fileno(), 0, os.SEEK_HOLE)
        except OSError as e:             # a file this cannot read is its own line, never a traceback (R-b, G4 PR 1)
            rows.append((n, f"{n}: original {want} -> ERROR {e.strerror or e}"))
            continue
        verdict = "SIZE" if st.st_size != want else ("dense" if hole == st.st_size else "HOLES")
        rows.append((n, f"{n}: size {st.st_size} original {want} allocated {st.st_blocks * 512} first hole {hole} "
                        f"-> {verdict}"))
    return rows


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    rows = check(Path(argv[0]), Path(argv[1]))
    for _n, line in rows:
        print(line)
    bad = sum(1 for _n, line in rows if not line.endswith("-> dense"))
    print(f"{len(rows)} files: " + ("all dense" if not bad else f"{bad} not dense"))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
