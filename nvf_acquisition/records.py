"""The canary record: 64 bytes that name themselves (Stage 2.6; generalises result 29's `MAGIC | tag | index | sha`).

    offset  size  field
    0       8     MAGIC  b"NVFCANRY"
    8       8     run_id     (u64, random per canary run: records of another run are never counted as this one's)
    16      4     buffer_id  (u32, the manifest's buffer)
    20      2     kind       (u16, KINDS)
    22      2     flags      (u16, 0)
    24      8     offset     (u64, the record's byte offset inside its buffer)
    32      32    sha256 of bytes 0..32

A record verifies itself: a stray MAGIC with any other body fails the digest. The offset is the buffer's own (for a
VMM buffer, from the start of its VA reservation; for one handle mapped twice, from the start of the handle), so a
reader that finds the record at device VA v of a buffer whose base is b expects offset v - b — a page placed at the
wrong VA, or read through the wrong translation, shows up as a record with the wrong offset or buffer.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

MAGIC = b"NVFCANRY"
SIZE = 64
_HEAD = struct.Struct("<8sQIHHQ")              # 32 bytes

KINDS = {"cumemalloc": 1, "vmm": 2, "pinned": 3, "registered": 4, "managed": 5, "freed": 6}
KIND_NAMES = {v: k for k, v in KINDS.items()}


@dataclass(frozen=True)
class Record:
    run_id: int
    buffer_id: int
    kind: int
    flags: int
    offset: int


def encode(run_id: int, buffer_id: int, kind: int, offset: int, flags: int = 0) -> bytes:
    head = _HEAD.pack(MAGIC, run_id, buffer_id, kind, flags, offset)
    return head + hashlib.sha256(head).digest()


def encode_range(run_id: int, buffer_id: int, kind: int, start: int, n: int, flags: int = 0) -> bytes:
    """n consecutive records for offsets start, start + 64, ... (start a multiple of 64)."""
    if start % SIZE:
        raise ValueError(f"record offset {start:#x} is not 64-byte aligned")
    out = bytearray(n * SIZE)
    for i in range(n):
        out[i * SIZE:(i + 1) * SIZE] = encode(run_id, buffer_id, kind, start + i * SIZE, flags)
    return bytes(out)


def decode(b: bytes) -> Record | None:
    """The record in 64 bytes, or None if they are not one (no MAGIC, or a body that fails its digest)."""
    if len(b) < SIZE or b[:8] != MAGIC:
        return None
    head = bytes(b[:32])
    if hashlib.sha256(head).digest() != bytes(b[32:64]):
        return None
    _m, run_id, buffer_id, kind, flags, offset = _HEAD.unpack(head)
    return Record(run_id, buffer_id, kind, flags, offset)


def page_verdict(data: bytes, run_id: int, buffer_id: int, first_offset: int) -> tuple[str, int, Record | None]:
    """(verdict, records checked, first wrong record) for bytes read at a buffer offset (64-byte aligned):
    "verified" (every record is this run's, this buffer's, at its own offset), "zero" (all bytes zero),
    "wrong_record" (a record of another buffer, run or offset), "not_records" (bytes that are no record at all)."""
    if first_offset % SIZE or len(data) % SIZE:
        raise ValueError("page_verdict needs 64-byte-aligned offset and length")
    if not any(data):
        return "zero", 0, None
    n = len(data) // SIZE
    for i in range(n):
        r = decode(data[i * SIZE:(i + 1) * SIZE])
        if r is None:
            return "not_records", i, None
        if (r.run_id, r.buffer_id, r.offset) != (run_id, buffer_id, first_offset + i * SIZE):
            return "wrong_record", i, r
    return "verified", n, None


def scan(read, ranges, run_id: int, chunk: int = 64 << 20) -> dict[str, int]:
    """{buffer id (str): records of run `run_id` found} in the given [start, end) ranges of an address space, read
    through read(offset, n) in chunks of `chunk` bytes. A record is counted where it starts on a 64-byte boundary of
    the address space (not of the chunk), and a chunk is read SIZE - 1 bytes past its end, so a record that straddles
    two chunks, or a range that does not start on a 64-byte boundary, is still found once (gate R133)."""
    key = MAGIC + run_id.to_bytes(8, "little")
    hits: dict[str, int] = {}
    for lo, hi in ranges:
        for off in range(lo, hi, chunk):
            end = min(off + chunk, hi)
            data = read(off, min(end + SIZE - 1, hi) - off)
            i = data.find(key)
            while 0 <= i < end - off:                     # starts inside this chunk: the next chunk owns the rest
                if (off + i) % SIZE == 0:
                    r = decode(data[i:i + SIZE])
                    if r is not None:
                        hits[str(r.buffer_id)] = hits.get(str(r.buffer_id), 0) + 1
                i = data.find(key, i + 1)
    return hits
