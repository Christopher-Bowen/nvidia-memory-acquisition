"""Canary manifest validation used before acquisition. Derived from the original canary rules."""

from __future__ import annotations
import json
from pathlib import Path

PAGE = 4096
SCHEMA = "nvf-canary/2"

def load_manifest(path) -> dict:
    return validate_manifest(json.loads(Path(path).read_text()), path)



def validate_manifest(doc: dict, path="manifest") -> dict:
    """Validate parsed truth, allowing consumers to hash and parse the same bytes."""
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: canary manifest must be an object")
    if doc.get("schema") != SCHEMA:
        raise ValueError(f"{path}: not a canary manifest ({SCHEMA}): schema {doc.get('schema')!r}")
    if doc.get("self_check_ok") is not True:
        raise ValueError(f"{path}: the canary's own self-check failed; nothing it holds can test the tool")
    missing = [k for k in ("run_id", "pid", "buffers") if k not in doc]
    if missing:
        raise ValueError(f"{path}: the manifest lacks {', '.join(missing)}: not a canary manifest the rules can judge")
    if type(doc["pid"]) is not int or doc["pid"] <= 0:
        raise ValueError(f"{path}: canary pid must be a positive integer")
    run_id = _h(doc["run_id"])
    if not 0 <= run_id < 1 << 64:
        raise ValueError(f"{path}: canary run_id must fit an unsigned 64-bit record field")
    if not isinstance(doc["buffers"], list) or not doc["buffers"]:
        raise ValueError(f"{path}: the manifest holds no buffers: nothing to judge (an empty canary is a skip, never a "
                         "pass; review R2, gate R123)")
    _validate_buffers(doc["buffers"])
    return doc



def _validate_buffers(buffers):
    ids = set()
    for buf in buffers:
        if not isinstance(buf, dict) or "id" not in buf:
            raise ValueError("canary buffers must be objects with ids")
        bid = str(buf["id"])
        if bid in ids:
            raise ValueError(f"duplicate canary buffer id {bid}")
        ids.add(bid)
        segments(buf)



def _h(v) -> int:
    if type(v) is int:
        return v
    if isinstance(v, str):
        return int(v, 16)
    raise ValueError("canary address or offset must be an integer or hexadecimal string")



def segments(buf: dict) -> list[tuple[str, int, int, str]]:
    """(route, start offset, end offset, expectation) for one buffer. Routes: "gpu" (the buffer's device VA),
    "alias:<va>" (a second VA of the same handle), "host" (the host pointer). Expectations: "records_vid",
    "records_sys", "records" (verified, any target), "records_owner_free" (VID, owner not judged), "unmapped",
    "not_wrong" (anything but a wrong record), "absent" (nothing verifies as this buffer), "recorded" (not judged)."""
    if not isinstance(buf, dict) or "kind" not in buf or "size" not in buf:
        raise ValueError("canary buffer needs kind and size")
    k, size = buf["kind"], buf["size"]
    if type(size) is not int or size <= 0 or size % PAGE:
        raise ValueError("canary buffer size must be positive and page aligned")

    def interval(pair):
        if not isinstance(pair, (list, tuple)) or len(pair) != 2 or any(isinstance(v, bool) for v in pair):
            raise ValueError("canary interval needs two endpoints")
        a, b = map(_h, pair)
        if not 0 <= a < b <= size or a % PAGE or b % PAGE:
            raise ValueError("canary interval must be aligned, nonempty and within its buffer")
        return a, b

    if k == "cumemalloc":
        return [("gpu", 0, size, "records_vid")]
    if k == "vmm":
        mapped, holes = buf.get("mapped", []), buf.get("holes", [])
        aliases = buf.get("aliases", [])
        if not all(isinstance(v, list) for v in (mapped, holes, aliases)):
            raise ValueError("VMM mapped, holes and aliases must be lists")
        out = [("gpu", *interval(pair), "records_vid") for pair in mapped]
        out += [("gpu", *interval(pair), "unmapped") for pair in holes]
        cursor = 0
        for _, a, b, _ in sorted(out, key=lambda seg: seg[1]):
            if a != cursor:
                raise ValueError("VMM mappings and holes must cover the buffer exactly once")
            cursor = b
        if cursor != size:
            raise ValueError("VMM mappings and holes must cover the buffer exactly once")
        addresses = [_h(va) for va in aliases]
        if len(set(addresses)) != len(addresses) or any(va <= 0 or va % PAGE for va in addresses):
            raise ValueError("VMM aliases must be distinct, positive, page-aligned addresses")
        out += [(f"alias:{va}", 0, size, "records_vid") for va in aliases]
        return out
    if k in ("pinned", "registered"):
        return [("gpu", 0, size, "records_sys"), ("host", 0, size, "records")]
    if k == "managed":
        gpu = buf.get("prefetched_to_gpu")
        g0, g1 = interval(gpu) if gpu is not None else (0, 0)
        out = [("gpu", g0, g1, "records_owner_free")] if g1 > g0 else []
        rest = [(a, b) for a, b in ((0, g0), (g1, size)) if b > a]
        out += [("gpu", a, b, "not_wrong") for a, b in rest]
        out += [("host", a, b, "records") for a, b in rest]
        return out
    if k == "freed":
        if not isinstance(buf.get("standalone"), bool):
            raise ValueError(f"freed buffer {buf.get('name')}: no measured 'standalone' (a manifest older than "
                             f"{SCHEMA})")
        return [("gpu", 0, size, "absent" if buf["standalone"] else "recorded")]
    raise ValueError(f"buffer {buf.get('name')}: unknown kind {k!r}")
