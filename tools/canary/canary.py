#!/usr/bin/env python3
"""nvf canary — hold GPU and host buffers whose every 64-byte record names itself, for a held-out capture (Stage 2.6).

    PYTHONPATH=<repo> python3 tools/canary/canary.py --libcuda <libcuda.so.<driver version> matching the module> \
        --manifest <session dir>/canary.json [--matrix default|small] [--seed N]

Unprivileged, through the CUDA driver API with ctypes (result 29's method: no toolkit, no framework allocator in
between). It allocates the matrix below, fills every buffer with records (nvforensics.truth.records), reads each
buffer back and verifies it (a write that did not land must not look like a tool failure), frees the negative
control, writes the manifest, prints `READY manifest=<path> pid=<pid>` and holds every allocation until it gets
SIGUSR1 / SIGTERM / SIGINT or the line `release` on stdin; then it frees everything and prints `RELEASED`.

The matrix exercises different allocation paths on purpose (sizes are the point, not the volume):
  cumemalloc  4 KiB, 60 KiB (small: the driver may sub-allocate them from one RM allocation), 64 KiB, 1 MiB + 4 KiB,
              2 MiB, 2 MiB + 4 KiB (big-page and size-class edges), 31 MiB, 256 MiB, 1 GiB (large, multi-chunk)
  vmm         one 2 MiB handle; one 64 MiB handle; 16 x 2 MiB handles mapped in a shuffled order (physically
              non-contiguous by construction); one handle mapped at two VAs (legitimate aliasing); an 8 MiB
              reservation with two handles mapped and two slots left as holes
  pinned      cuMemHostAlloc 4 KiB, 2 MiB, 16 MiB (beyond the 4 MiB contiguous limit)
  registered  an 8 MiB anonymous mapping registered with cuMemHostRegister (an OsDescMemory object in RM)
  managed     4 KiB, 2 MiB, 64 MiB prefetched to the GPU; 16 MiB left on the host; 8 MiB with its first half
              prefetched (split residency)
  freed       two negative controls, filled and freed before READY. A standalone one (64 MiB): its own allocation,
              returned to RM on free (scrub-on-free, result 30: its records must be nowhere). A residue one (64 KiB):
              the driver sub-allocates small buffers from a shared block (rehearsal 2026-10-22: a 64 KiB buffer
              placed 4 KiB after a held 4 KiB one), so freeing it returns nothing to RM and its records may stay
              in the canary's live block. Each freed buffer's `standalone` is measured, not assumed: its base is
              aligned to the device's allocation granularity and no held buffer lies in the granularity-rounded
              span around it.
VMM sizes are rounded up to the device's allocation granularity (recorded). The selected GPU PCI identity and UUID are recorded.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import mmap
import os
import random
import signal
import sys
import threading
import tempfile
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))        # the repo: nvforensics.truth.records
from nvf_acquisition import records as R  # noqa: E402
from nvforensics.pci import normalize_pci  # noqa: E402

KiB, MiB, GiB = 1 << 10, 1 << 20, 1 << 30
CHUNK = 4 * MiB                       # records are written and checked this many bytes at a time
SCHEMA = "nvf-canary/2"                # /2: freed buffers carry `standalone` (measured) and `role` (expected)
# NVIDIA 570.133.07 uvm_va_block_types.h: UVM_VA_BLOCK_BITS=21. Keep independently
# controlled managed payloads in distinct blocks, even when CUDA packs allocations.
MANAGED_BLOCK = 2 * MiB

MATRIX = {
    "default": [
        *({"name": f"malloc_{n}", "kind": "cumemalloc", "size": s} for n, s in (
            ("4k", 4 * KiB), ("60k", 60 * KiB), ("64k", 64 * KiB), ("1m_4k", MiB + 4 * KiB), ("2m", 2 * MiB),
            ("2m_4k", 2 * MiB + 4 * KiB), ("31m", 31 * MiB), ("256m", 256 * MiB), ("1g", GiB))),
        {"name": "vmm_2m", "kind": "vmm", "layout": "packed", "handles": [2 * MiB]},
        {"name": "vmm_64m", "kind": "vmm", "layout": "packed", "handles": [64 * MiB]},
        {"name": "vmm_shuffled", "kind": "vmm", "layout": "shuffled", "handles": [2 * MiB] * 16},
        {"name": "vmm_alias", "kind": "vmm", "layout": "alias", "handles": [2 * MiB]},
        {"name": "vmm_holes", "kind": "vmm", "layout": "holes", "handles": [2 * MiB] * 2, "slots": 4},
        *({"name": f"pinned_{n}", "kind": "pinned", "size": s} for n, s in (
            ("4k", 4 * KiB), ("2m", 2 * MiB), ("16m", 16 * MiB))),
        {"name": "registered_8m", "kind": "registered", "size": 8 * MiB},
        *({"name": f"managed_{n}", "kind": "managed", "size": s, "residency": r} for n, s, r in (
            ("4k_gpu", 4 * KiB, "gpu"), ("2m_gpu", 2 * MiB, "gpu"), ("64m_gpu", 64 * MiB, "gpu"),
            ("16m_host", 16 * MiB, "host"), ("8m_split", 8 * MiB, "split"))),
        {"name": "freed_64m", "kind": "freed", "size": 64 * MiB, "role": "standalone"},
        {"name": "freed_sub_64k", "kind": "freed", "size": 64 * KiB, "role": "residue"},
    ],
    "small": [                        # the box rehearsal: every path, tiny sizes
        {"name": "malloc_4k", "kind": "cumemalloc", "size": 4 * KiB},
        {"name": "malloc_2m_4k", "kind": "cumemalloc", "size": 2 * MiB + 4 * KiB},
        {"name": "vmm_shuffled", "kind": "vmm", "layout": "shuffled", "handles": [2 * MiB] * 4},
        {"name": "vmm_alias", "kind": "vmm", "layout": "alias", "handles": [2 * MiB]},
        {"name": "vmm_holes", "kind": "vmm", "layout": "holes", "handles": [2 * MiB] * 2, "slots": 4},
        {"name": "pinned_4k", "kind": "pinned", "size": 4 * KiB},
        {"name": "registered_64k", "kind": "registered", "size": 64 * KiB},
        {"name": "managed_4k_gpu", "kind": "managed", "size": 4 * KiB, "residency": "gpu"},
        {"name": "managed_128k_split", "kind": "managed", "size": 128 * KiB, "residency": "split"},
        {"name": "freed_4m", "kind": "freed", "size": 4 * MiB, "role": "standalone"},
        {"name": "freed_sub_64k", "kind": "freed", "size": 64 * KiB, "role": "residue"},
    ],
}


# ---------------------------------------------------------------------------------------------- CUDA driver API
class CudaError(RuntimeError):
    pass


class _Loc(ctypes.Structure):
    _fields_ = [("type", ctypes.c_int), ("id", ctypes.c_int)]


class _AllocFlags(ctypes.Structure):
    _fields_ = [("compressionType", ctypes.c_ubyte), ("gpuDirectRDMACapable", ctypes.c_ubyte),
                ("usage", ctypes.c_ushort), ("reserved", ctypes.c_ubyte * 4)]


class _AllocProp(ctypes.Structure):       # CUmemAllocationProp
    _fields_ = [("type", ctypes.c_int), ("requestedHandleTypes", ctypes.c_int), ("location", _Loc),
                ("win32HandleMetaData", ctypes.c_void_p), ("allocFlags", _AllocFlags)]


class _AccessDesc(ctypes.Structure):      # CUmemAccessDesc
    _fields_ = [("location", _Loc), ("flags", ctypes.c_int)]


class Cuda:
    """The driver calls the canary makes, one method each; every result is checked."""
    U64, SZ = ctypes.c_uint64, ctypes.c_size_t

    def __init__(self, libpath: str, ordinal: int = 0, pci: str | None = None):
        self.lib = ctypes.CDLL(libpath)
        self._call("cuInit", 0)
        v = ctypes.c_int()
        self._call("cuDriverGetVersion", ctypes.byref(v))
        self.driver_version = v.value
        d = ctypes.c_int()
        if pci:
            pci = normalize_pci(pci)
            self._call("cuDeviceGetByPCIBusId", ctypes.byref(d), pci.encode("ascii"))
        else:
            self._call("cuDeviceGet", ctypes.byref(d), ordinal)
        self.dev = d.value
        bus = ctypes.create_string_buffer(32)
        self._call("cuDeviceGetPCIBusId", bus, len(bus), self.dev)
        self.pci = normalize_pci(bus.value.decode("ascii"))
        if pci and self.pci != pci:
            raise CudaError(f"CUDA selected {self.pci}, requested {pci}")
        uid = (ctypes.c_ubyte * 16)()
        self._call("cuDeviceGetUuid", ctypes.byref(uid), self.dev)
        self.uuid = "gpu-" + str(uuid.UUID(bytes=bytes(uid)))
        name = ctypes.create_string_buffer(256)
        self._call("cuDeviceGetName", name, 256, self.dev)
        self.device_name = name.value.decode(errors="replace")
        self.ctx = ctypes.c_void_p()
        self._call("cuDevicePrimaryCtxRetain", ctypes.byref(self.ctx), self.dev)
        try:
            self._call("cuCtxSetCurrent", self.ctx)
        except BaseException:
            self.close()
            raise
        self.prop = _AllocProp(type=1, requestedHandleTypes=0, location=_Loc(type=1, id=self.dev))

    def _call(self, fn: str, *args) -> None:
        r = getattr(self.lib, fn)(*args)
        if r != 0:
            s = ctypes.c_char_p()
            self.lib.cuGetErrorName(r, ctypes.byref(s))
            raise CudaError(f"{fn}: {s.value.decode() if s.value else r}")

    # device memory
    def mem_alloc(self, size: int) -> int:
        p = self.U64()
        self._call("cuMemAlloc_v2", ctypes.byref(p), self.SZ(size))
        return p.value

    def mem_free(self, va: int) -> None:
        self._call("cuMemFree_v2", self.U64(va))

    def htod(self, va: int, data: bytes) -> None:
        self._call("cuMemcpyHtoD_v2", self.U64(va), ctypes.c_char_p(data), self.SZ(len(data)))

    def dtoh(self, va: int, n: int) -> bytes:
        buf = ctypes.create_string_buffer(n)
        self._call("cuMemcpyDtoH_v2", buf, self.U64(va), self.SZ(n))
        return buf.raw

    def address_range(self, va: int) -> tuple[int, int]:
        b, s = self.U64(), self.SZ()
        self._call("cuMemGetAddressRange_v2", ctypes.byref(b), ctypes.byref(s), self.U64(va))
        return b.value, s.value

    # VMM
    def vmm_granularity(self) -> int:
        g = self.SZ()
        self._call("cuMemGetAllocationGranularity", ctypes.byref(g), ctypes.byref(self.prop), 0)
        return g.value

    def vmm_create(self, size: int) -> int:
        h = ctypes.c_ulonglong()
        self._call("cuMemCreate", ctypes.byref(h), self.SZ(size), ctypes.byref(self.prop), ctypes.c_ulonglong(0))
        return h.value

    def vmm_reserve(self, size: int) -> int:
        p = self.U64()
        self._call("cuMemAddressReserve", ctypes.byref(p), self.SZ(size), self.SZ(0), self.U64(0),
                   ctypes.c_ulonglong(0))
        return p.value

    def vmm_map(self, va: int, size: int, handle: int) -> None:
        self._call("cuMemMap", self.U64(va), self.SZ(size), self.SZ(0), ctypes.c_ulonglong(handle),
                   ctypes.c_ulonglong(0))
        desc = _AccessDesc(location=_Loc(type=1, id=self.dev), flags=3)        # PROT_READWRITE
        try:
            self._call("cuMemSetAccess", self.U64(va), self.SZ(size), ctypes.byref(desc), self.SZ(1))
        except BaseException:
            self.vmm_unmap(va, size)
            raise

    def vmm_unmap(self, va: int, size: int) -> None:
        self._call("cuMemUnmap", self.U64(va), self.SZ(size))

    def vmm_release(self, handle: int) -> None:
        self._call("cuMemRelease", ctypes.c_ulonglong(handle))

    def vmm_free_va(self, va: int, size: int) -> None:
        self._call("cuMemAddressFree", self.U64(va), self.SZ(size))

    # host memory the GPU maps
    def host_alloc(self, size: int) -> int:
        p = ctypes.c_void_p()
        self._call("cuMemHostAlloc", ctypes.byref(p), self.SZ(size), ctypes.c_uint(1 | 2))     # PORTABLE | DEVICEMAP
        return p.value

    def host_free(self, ptr: int) -> None:
        self._call("cuMemFreeHost", ctypes.c_void_p(ptr))

    def host_register(self, ptr: int, size: int) -> None:
        self._call("cuMemHostRegister_v2", ctypes.c_void_p(ptr), self.SZ(size), ctypes.c_uint(1 | 2))

    def host_unregister(self, ptr: int) -> None:
        self._call("cuMemHostUnregister", ctypes.c_void_p(ptr))

    def host_dev_ptr(self, ptr: int) -> int:
        p = self.U64()
        self._call("cuMemHostGetDevicePointer_v2", ctypes.byref(p), ctypes.c_void_p(ptr), ctypes.c_uint(0))
        return p.value

    @staticmethod
    def host_write(ptr: int, data: bytes) -> None:
        ctypes.memmove(ptr, data, len(data))

    @staticmethod
    def host_read(ptr: int, n: int) -> bytes:
        return ctypes.string_at(ptr, n)

    # managed
    def managed_alloc(self, size: int) -> int:
        p = self.U64()
        self._call("cuMemAllocManaged", ctypes.byref(p), self.SZ(size), ctypes.c_uint(1))          # ATTACH_GLOBAL
        return p.value

    def prefetch(self, va: int, size: int, to_gpu: bool) -> None:
        self._call("cuMemPrefetchAsync", self.U64(va), self.SZ(size), ctypes.c_int(self.dev if to_gpu else -1),
                   ctypes.c_void_p(0))

    def synchronize(self) -> None:
        self._call("cuCtxSynchronize")

    def last_prefetch_location(self, va: int, size: int) -> int:
        """Last requested destination (4), NOT current residency: ordinal, -1 CPU, -2 none/mixed."""
        v = ctypes.c_int()
        self._call("cuMemRangeGetAttribute", ctypes.byref(v), self.SZ(4), ctypes.c_int(4), self.U64(va),
                   self.SZ(size))
        return v.value

    def close(self) -> None:
        self._call("cuDevicePrimaryCtxRelease_v2", self.dev)


# ---------------------------------------------------------------------------------------------- the run
def _fill(write, run_id: int, bid: int, kind: str, size: int) -> int:
    """Write records over [0, size) through write(offset, bytes); returns the record count."""
    k = R.KINDS[kind]
    for off in range(0, size, CHUNK):
        n = min(CHUNK, size - off) // R.SIZE
        write(off, R.encode_range(run_id, bid, k, off, n))
    return size // R.SIZE


def _check(read, run_id: int, bid: int, size: int, ranges=None) -> dict:
    """Read [0, size) (or the given [start, end) ranges) back through read(offset, n) and verify every record."""
    out = {"records": 0, "verified": 0, "bad": [], "bad_more": 0}
    for a, b in (ranges or [(0, size)]):
        for off in range(a, b, CHUNK):
            n = min(CHUNK, b - off)
            verdict, k, _wrong = R.page_verdict(read(off, n), run_id, bid, off)
            out["records"] += n // R.SIZE
            if verdict == "verified":
                out["verified"] += k
            elif len(out["bad"]) < 8:
                out["bad"].append({"offset": hex(off), "verdict": verdict, "at_record": k})
            else:
                out["bad_more"] += 1            # gate R136: the chunks past the first eight bad ones are counted
    out["ok"] = out["verified"] == out["records"]
    return out


def _standalone(va: int, size: int, block: int, bufs: list[dict]) -> dict:
    """Is a buffer about to be freed its own allocation? Measured from the VAs: its base is block-aligned and no held
    buffer (or alias) lies in its block-rounded span. Otherwise the driver sub-allocated it from a block a held buffer
    keeps alive, and freeing it returns nothing to RM."""
    lo, hi = va // block * block, -(-(va + size) // block) * block
    near = []
    for x in bufs:
        if x.get("state") != "held" or "device_va" not in x:
            continue
        spans = [(int(x["device_va"], 16), x["size"])] + [(int(a, 16), x.get("slot_size", x["size"]))
                                                          for a in x.get("aliases", [])]
        if any(a < hi and lo < a + n for a, n in spans):
            near.append(x["name"])
    return {"standalone": va % block == 0 and not near, "shares_block_with": near}


def _vmm_slots(spec: dict, gran: int) -> tuple[int, list[int]]:
    """(slot size, slot of each handle) for a VMM buffer's layout."""
    slot = max(-(-max(spec["handles"]) // gran) * gran, gran)
    n = len(spec["handles"])
    if spec["layout"] == "holes":
        return slot, [2 * i for i in range(n)]                       # slots 0, 2, ...: the odd ones stay unmapped
    return slot, list(range(n))


def _managed_allocate(cuda, size: int) -> tuple[int, dict]:
    """Return a logical payload inside a block-isolated backing allocation; free the backing base."""
    if size <= 0 or size % (4 * KiB):
        raise ValueError("managed payload must contain whole 4 KiB pages")
    span = -(-size // MANAGED_BLOCK) * MANAGED_BLOCK
    reserved = span + MANAGED_BLOCK        # enough padding for an unaligned CUDA allocation base
    base = cuda.managed_alloc(reserved)
    va = -(-base // MANAGED_BLOCK) * MANAGED_BLOCK
    return va, {"base": hex(base), "size": reserved, "payload_offset": va - base,
                "isolation_bytes": MANAGED_BLOCK, "isolated_span": [hex(va), hex(va + span)]}


def _prepare_managed(cuda, bufs: list[dict]) -> dict:
    """After ALL buffer fills/checks: prepare CPU ranges, then GPU ranges, and synchronize.

    No managed payload is read from the host after this barrier. Querying the last
    prefetch request is non-faulting metadata, not a physical-residency measurement.
    """
    managed = [b for b in bufs if b["kind"] == "managed"]
    spans = sorted((int(b["managed_allocation"]["isolated_span"][0], 16),
                    int(b["managed_allocation"]["isolated_span"][1], 16)) for b in managed)
    if any(a[1] > b[0] for a, b in zip(spans, spans[1:])):
        raise RuntimeError("managed payloads share an isolation block")
    for b in managed:
        b["prefetch_requests"] = []
    for to_gpu in (False, True):
        requests = 0
        for b in managed:
            size, res = b["size"], b["residency"]
            gpu_end = {"gpu": size, "split": size // 2, "host": 0}[res]
            start, end = (0, gpu_end) if to_gpu else (gpu_end, size)
            if start == end:
                continue
            cuda.prefetch(int(b["device_va"], 16) + start, end - start, to_gpu=to_gpu)
            b["prefetch_requests"].append({"range": [hex(start), hex(end)],
                                            "target": "gpu" if to_gpu else "host"})
            requests += 1
        if requests:
            cuda.synchronize()
    for b in managed:
        va = int(b["device_va"], 16)
        for request in b["prefetch_requests"]:
            start, end = (int(x, 16) for x in request["range"])
            last = cuda.last_prefetch_location(va + start, end - start)
            request["last_requested_location"] = last
            expected = cuda.dev if request["target"] == "gpu" else -1
            if last != expected:
                raise RuntimeError(f"{b['name']}: last prefetch request does not match {request['target']}")
        b["last_prefetch_location"] = cuda.last_prefetch_location(va, b["size"])
    return {"version": 1, "phase": "completed" if managed else "not_applicable",
            "isolation_bytes": MANAGED_BLOCK, "host_initialization_complete": True,
            "prefetch_synchronized": True, "residency_observed": False}


def run(cuda, matrix: list[dict], run_id: int, seed: int, log=print) -> tuple[dict, list]:
    """Allocate, fill and check the matrix; free the negative control. Returns (manifest buffers part, release list)."""
    held = []
    try:
        return _run(cuda, matrix, run_id, seed, log, held)
    except BaseException:
        release(cuda, held)
        raise


def _run(cuda, matrix, run_id, seed, log, held):
    rng = random.Random(seed)
    gran = cuda.vmm_granularity()
    bufs = []
    for bid, spec in enumerate(matrix, start=1):
        kind = spec["kind"]
        b = {"id": bid, "name": spec["name"], "kind": kind}
        if kind in ("cumemalloc", "freed"):
            size = spec["size"]
            va = cuda.mem_alloc(size)
            held.append(("mem", va))
            b.update(size=size, device_va=hex(va))
            base, rsize = cuda.address_range(va)
            b["address_range"] = {"base": hex(base), "size": rsize}
            b["records"] = _fill(lambda o, d: cuda.htod(va + o, d), run_id, bid, kind, size)
            b["self_check"] = _check(lambda o, n: cuda.dtoh(va + o, n), run_id, bid, size)
            if kind == "freed":
                b.update(role=spec.get("role"), block=gran, **_standalone(va, size, gran, bufs))
                cuda.mem_free(va)
                held.pop()
                b["state"] = "freed before READY"
            else:
                b["state"] = "held"
        elif kind == "vmm":
            slot, slots = _vmm_slots(spec, gran)
            nslots = spec.get("slots", len(slots)) if spec["layout"] == "holes" else len(slots)
            if spec["layout"] == "shuffled":
                rng.shuffle(slots)
            handles = []
            for _ in spec["handles"]:
                handle = cuda.vmm_create(slot)
                handles.append(handle)
                held.append(("handle", handle))
            res = cuda.vmm_reserve(slot * nslots)
            held.append(("va", res, slot * nslots))
            for h, s in zip(handles, slots):
                cuda.vmm_map(res + s * slot, slot, h)
                held.append(("unmap", res + s * slot, slot))
            mapped = sorted((s * slot, (s + 1) * slot) for s in slots)
            b.update(size=slot * nslots, device_va=hex(res), granularity=gran, slot_size=slot,
                     handles=[{"index": i, "slot": s, "va": hex(res + s * slot)} for i, s in enumerate(slots)],
                     mapped=[[hex(a), hex(e)] for a, e in mapped],
                     holes=[[hex(s * slot), hex((s + 1) * slot)] for s in range(nslots) if s not in slots])
            b["records"] = 0
            # records carry the offset from the reservation base: write each mapped range at its own offsets
            for a, e in mapped:
                for off in range(a, e, CHUNK):
                    n = min(CHUNK, e - off) // R.SIZE
                    cuda.htod(res + off, R.encode_range(run_id, bid, R.KINDS["vmm"], off, n))
                    b["records"] += n
            b["self_check"] = _check(lambda o, n: cuda.dtoh(res + o, n), run_id, bid, slot * nslots, mapped)
            if spec["layout"] == "alias":                            # the same handle at a second VA
                res2 = cuda.vmm_reserve(slot)
                held.append(("va", res2, slot))
                cuda.vmm_map(res2, slot, handles[0])
                held.append(("unmap", res2, slot))
                b["aliases"] = [hex(res2)]
                b["alias_check"] = _check(lambda o, n: cuda.dtoh(res2 + o, n), run_id, bid, slot)
            b["state"] = "held"
        elif kind in ("pinned", "registered"):
            size = spec["size"]
            if kind == "pinned":
                ptr = cuda.host_alloc(size)
                held.append(("hostfree", ptr))
                keep = None
            else:
                keep = mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
                ptr = ctypes.addressof(ctypes.c_char.from_buffer(keep))
                cuda.host_register(ptr, size)
                held.append(("unregister", ptr, keep))
            b["records"] = _fill(lambda o, d: cuda.host_write(ptr + o, d), run_id, bid, kind, size)
            va = cuda.host_dev_ptr(ptr)
            b.update(size=size, host_ptr=hex(ptr), device_va=hex(va))
            b["self_check"] = _check(lambda o, n: cuda.dtoh(va + o, n), run_id, bid, size)     # read by the GPU
            b["state"] = "held"
        elif kind == "managed":
            size = spec["size"]
            res = spec["residency"]
            if res not in ("gpu", "host", "split") or (res == "split" and size % (8 * KiB)):
                raise ValueError("managed residency must use whole 4 KiB pages")
            va, allocation = _managed_allocate(cuda, size)
            held.append(("mem", int(allocation["base"], 16)))
            b["records"] = _fill(lambda o, d: cuda.host_write(va + o, d), run_id, bid, kind, size)
            b["self_check"] = _check(lambda o, n: cuda.host_read(va + o, n), run_id, bid, size)
            b["self_check"]["where"] = "host, before any prefetch"
            gpu = {"gpu": (0, size), "split": (0, size // 2), "host": None}[res]
            b.update(size=size, device_va=hex(va), host_ptr=hex(va), residency=res,
                     prefetched_to_gpu=None if gpu is None else [hex(gpu[0]), hex(gpu[1])],
                     managed_allocation=allocation)
            b["state"] = "held"
        else:
            raise ValueError(f"unknown kind {kind!r}")
        log(f"  {bid:2d} {spec['name']:22s} {kind:10s} {b['size']:>12,} B  va {b['device_va']}  "
            f"self-check {'ok' if b['self_check']['ok'] else 'FAILED'}"
            + ("" if kind != "freed" else "  standalone" if b["standalone"]
               else f"  sub-allocated (block shared with {', '.join(b['shares_block_with']) or 'unaligned base'})"))
        bufs.append(b)
    preparation = _prepare_managed(cuda, bufs)
    return {"granularity": gran, "buffers": bufs, "managed_preparation": preparation}, held


def release(cuda, held: list) -> None:
    """Free in reverse order: mappings before handles and reservations, registrations before their memory."""
    errors = []
    while held:
        item = held.pop()
        op = item[0]
        try:
            if op == "mem":
                cuda.mem_free(item[1])
            elif op == "unmap":
                cuda.vmm_unmap(item[1], item[2])
            elif op == "handle":
                cuda.vmm_release(item[1])
            elif op == "va":
                cuda.vmm_free_va(item[1], item[2])
            elif op == "hostfree":
                cuda.host_free(item[1])
            elif op == "unregister":
                cuda.host_unregister(item[1])
        except Exception as exc:
            errors.append(f"{op}: {exc}")
    if errors:
        raise CudaError("canary cleanup failed: " + "; ".join(errors))


def publish_manifest(path: Path, doc: dict) -> None:
    """Publish a complete manifest once; never replace an earlier run's evidence."""
    with tempfile.NamedTemporaryFile(mode="w", prefix=f".{path.name}.", dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(json.dumps(doc, indent=1) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
            os.link(tmp, path)
        finally:
            tmp.unlink()


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()


def manifest(cuda, libpath: str, matrix_name: str, run_id: int, seed: int, part: dict) -> dict:
    bufs = part["buffers"]
    try:
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        boot_id = None
    return {
        "schema": SCHEMA, "record_format": "nvforensics.truth.records (64 B: MAGIC, run_id, buffer_id, kind, flags, "
                                           "offset, sha256)",
        "run_id": f"{run_id:#018x}", "seed": seed, "matrix": matrix_name, "pid": os.getpid(),
        "comm": Path(f"/proc/{os.getpid()}/comm").read_text().strip() if Path(f"/proc/{os.getpid()}/comm").exists()
        else None,
        "boot_id": boot_id, "written_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "monotonic_s": time.clock_gettime(time.CLOCK_MONOTONIC),
        "libcuda": {"path": libpath, "sha256": _sha256(libpath) if os.path.exists(libpath) else None},
        "driver_version": cuda.driver_version, "device": {"ordinal": cuda.dev, "name": cuda.device_name,
                                                          "pci": getattr(cuda, "pci", None),
                                                          "uuid": getattr(cuda, "uuid", None)},
        "vmm_granularity": part["granularity"], "buffers": bufs,
        "managed_preparation": part["managed_preparation"],
        "self_check_ok": all(b["self_check"]["ok"] and b.get("alias_check", {"ok": True})["ok"] for b in bufs),
        "totals": {"buffers": len(bufs), "records": sum(b["records"] for b in bufs),
                   "held_bytes": sum(b["size"] for b in bufs if b["state"] == "held"),
                   "managed_reserved_bytes": sum(b["managed_allocation"]["size"] for b in bufs
                                                 if b["kind"] == "managed")},
    }


def _wait() -> str:
    ev, why = threading.Event(), []

    def on(sig, _frame):
        why.append(signal.Signals(sig).name)
        ev.set()
    for s in (signal.SIGUSR1, signal.SIGTERM, signal.SIGINT):
        signal.signal(s, on)

    def stdin():
        for line in sys.stdin:
            if line.strip() == "release":
                why.append("stdin")
                ev.set()
                return
    if not sys.stdin.closed and sys.stdin.readable():
        threading.Thread(target=stdin, daemon=True).start()
    ev.wait()
    return why[0] if why else "?"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--libcuda", required=True, help="the libcuda matching the loaded kernel module (no default)")
    ap.add_argument("--manifest", required=True, help="where to write the manifest (the session directory)")
    ap.add_argument("--gpu-pci", type=normalize_pci, help="select this PCI GPU and record its identity")
    ap.add_argument("--matrix", choices=sorted(MATRIX), default="default")
    ap.add_argument("--seed", type=int, default=None, help="shuffle seed (default: from the run id)")
    args = ap.parse_args(argv)
    manifest_path = Path(args.manifest)
    if os.path.lexists(manifest_path):
        ap.error(f"{manifest_path} already exists: choose a new manifest")
    if not manifest_path.parent.is_dir():
        ap.error(f"manifest parent does not exist: {manifest_path.parent}")
    run_id = int.from_bytes(os.urandom(8), "little")
    seed = args.seed if args.seed is not None else run_id & 0xFFFFFFFF
    cuda = Cuda(args.libcuda, pci=args.gpu_pci)
    print(f"canary {args.matrix}: run {run_id:#018x}, pid {os.getpid()}, {cuda.device_name}, driver "
          f"{cuda.driver_version}", flush=True)
    held = []
    try:
        part, held = run(cuda, MATRIX[args.matrix], run_id, seed, log=lambda s: print(s, flush=True))
        doc = manifest(cuda, args.libcuda, args.matrix, run_id, seed, part)
        publish_manifest(manifest_path, doc)
        if not doc["self_check_ok"]:
            print("SELF-CHECK FAILED: a buffer does not read back as written; not holding", flush=True)
            return 2
        print(f"READY manifest={args.manifest} pid={os.getpid()} held={doc['totals']['held_bytes']:,} B", flush=True)
        why = _wait()
    finally:
        try:
            release(cuda, held)
        finally:
            cuda.close()
    print(f"RELEASED ({why})", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
