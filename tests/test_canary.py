"""Stage 2.6 canary: the record format (nvforensics.truth.records) and the canary program (tools/canary/canary.py)
run against a fake CUDA driver — every allocation path, the self-check, the negative control, the manifest. The
real driver calls are exercised on the box (`--matrix small` rehearsal)."""
import importlib.util
import json
from pathlib import Path

import pytest

from nvf_acquisition import records as R

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("canary", ROOT / "tools" / "canary" / "canary.py")
canary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(canary)


# ---------------------------------------------------------------------------------------------- records
def test_the_scan_counts_a_run_s_records_wherever_the_chunks_fall():
    """Gate R133: the plugin's freed-buffer scan read 64 MiB chunks and took records at 64-byte offsets of the chunk,
    so a record straddling two chunks was missed and a range starting off a 64-byte boundary misread alignment. The
    scan (nvforensics.truth.records.scan) counts at the address space's own 64-byte boundaries, once each."""
    run, other = 0x1122334455667788, 0x99
    mem = bytearray(0x400)
    mem[0x40:0x80] = R.encode(run, 3, R.KINDS["freed"], 0)                    # inside the first chunk
    mem[0xC0:0x100] = R.encode(run, 3, R.KINDS["freed"], 0x40)                # straddles 0x100 - 0x10 = 0xF0
    mem[0x140:0x180] = R.encode(run, 4, R.KINDS["freed"], 0)
    mem[0x1A8:0x1E8] = R.encode(run, 4, R.KINDS["freed"], 0x40)               # not on a 64-byte boundary
    mem[0x200:0x240] = R.encode(other, 4, R.KINDS["freed"], 0)                # another run's record
    read = lambda off, n: bytes(mem[off:off + n])                             # noqa: E731
    assert R.scan(read, [(0x10, 0x400)], run, chunk=0xE0) == {"3": 2, "4": 1}  # chunks start off a boundary
    assert R.scan(read, [(0, 0x400)], run, chunk=0x40) == {"3": 2, "4": 1}     # one record per chunk, exactly
    assert R.scan(read, [(0, 0xF0)], run, chunk=0x1000) == {"3": 1}            # a record cut by the range: not one


def test_the_self_check_counts_bad_chunks_past_the_eight_it_lists():
    """Gate R136: the canary's self-check listed the first eight bad chunks and dropped the rest without a word."""
    out = canary._check(lambda off, n: bytes(n), 0x1, 2, 10 * canary.CHUNK)  # every chunk zero: none verifies
    assert len(out["bad"]) == 8 and out["bad_more"] == 2 and out["ok"] is False


def test_a_record_names_itself_and_any_change_breaks_it():
    rec = R.encode(0xABCDEF, 7, R.KINDS["vmm"], 0x40)
    assert len(rec) == 64 and R.decode(rec) == R.Record(0xABCDEF, 7, R.KINDS["vmm"], 0, 0x40)
    for i in (0, 8, 16, 20, 24, 40, 63):                                  # magic, run, buffer, kind, offset, digest
        bad = bytearray(rec)
        bad[i] ^= 1
        assert R.decode(bytes(bad)) is None
    with pytest.raises(ValueError):
        R.encode_range(1, 1, 1, 0x20, 2)


def test_page_verdicts_tell_verified_zero_wrong_and_garbage_apart():
    run = 0x1234
    page = R.encode_range(run, 3, 1, 0x1000, 64)
    assert R.page_verdict(page, run, 3, 0x1000) == ("verified", 64, None)
    assert R.page_verdict(bytes(4096), run, 3, 0x1000) == ("zero", 0, None)
    v, i, rec = R.page_verdict(page, run, 3, 0x2000)                     # the right buffer one page off
    assert (v, i, rec.offset) == ("wrong_record", 0, 0x1000)
    v, _i, rec = R.page_verdict(page, run, 4, 0x1000)                    # another buffer's page
    assert v == "wrong_record" and rec.buffer_id == 3
    assert R.page_verdict(page, run + 1, 3, 0x1000)[0] == "wrong_record"  # another run's canary
    assert R.page_verdict(b"\x11" * 4096, run, 3, 0x1000)[0] == "not_records"


# ---------------------------------------------------------------------------------------------- the program
class FakeCuda:
    """Device and host address spaces over bytearrays: enough of the driver for the canary's logic."""
    GRAN = 2 << 20

    def __init__(self, corrupt=None, suballoc=False):
        self.suballoc, self.block_left = suballoc, None     # suballoc: small cuMemAllocs share a block, as the driver does
        self.objs, self.dev_maps, self.host_maps, self.next_va, self.next_host = {}, [], [], 0x7F0000000000, 0x5000000
        self.handles, self.reserved, self.freed, self.prefetched, self.corrupt = {}, [], [], [], corrupt
        self.driver_version, self.dev, self.device_name = 12080, 0, "Fake GA106"

    def _new(self, size):
        oid = len(self.objs) + 1
        self.objs[oid] = bytearray(size)
        return oid

    def _va(self, size, align=2 << 20):
        va = -(-self.next_va // align) * align
        self.next_va = va + size + align
        return va

    @staticmethod
    def _rw(maps, addr, n, data=None):
        out, a = bytearray(), addr
        while a < addr + n:
            m = next((m for m in maps if m[0] <= a < m[1]), None)
            if m is None:
                raise RuntimeError(f"unmapped {a:#x}")
            k = min(addr + n, m[1]) - a
            obj, off = m[2], m[3] + (a - m[0])
            if data is None:
                out += obj[off:off + k]
            else:
                obj[off:off + k] = data[a - addr:a - addr + k]
            a += k
        return bytes(out)

    def mem_alloc(self, size):
        if self.suballoc and size < self.GRAN:
            if self.block_left is None or self.block_left[1] - self.block_left[0] < size:
                b = self._va(self.GRAN)
                self.block_left = [b, b + self.GRAN]
            va = self.block_left[0]
            self.block_left[0] += -(-size // 4096) * 4096
            self.dev_maps.append((va, va + size, self.objs[self._new(size)], 0))
            return va
        va = self._va(size)
        self.dev_maps.append((va, va + size, self.objs[self._new(size)], 0))
        return va

    def mem_free(self, va):
        self.freed.append(va)
        self.dev_maps = [m for m in self.dev_maps if m[0] != va]

    def htod(self, va, data):
        if self.corrupt and self.corrupt[0] <= va < self.corrupt[1]:
            data = bytes(len(data))                                       # a write that does not land
        self._rw(self.dev_maps, va, len(data), data)

    def dtoh(self, va, n):
        return self._rw(self.dev_maps, va, n)

    def address_range(self, va):
        m = next(m for m in self.dev_maps if m[0] <= va < m[1])
        return m[0], m[1] - m[0]

    def vmm_granularity(self):
        return self.GRAN

    def vmm_create(self, size):
        h = 0x1000 + len(self.handles)
        self.handles[h] = self.objs[self._new(size)]
        return h

    def vmm_reserve(self, size):
        va = self._va(size)
        self.reserved.append((va, size))
        return va

    def vmm_map(self, va, size, h):
        self.dev_maps.append((va, va + size, self.handles[h], 0))

    def vmm_unmap(self, va, size):
        self.dev_maps = [m for m in self.dev_maps if m[0] != va]

    def vmm_release(self, h):
        del self.handles[h]

    def vmm_free_va(self, va, size):
        self.reserved.remove((va, size))

    def host_alloc(self, size):
        ptr = self.next_host
        self.next_host += size + 0x10000
        self.host_maps.append((ptr, ptr + size, self.objs[self._new(size)], 0))
        return ptr

    def host_free(self, ptr):
        self.host_maps = [m for m in self.host_maps if m[0] != ptr]

    def host_register(self, ptr, size):
        import ctypes
        buf = (ctypes.c_char * size).from_address(ptr)
        self.host_maps.append((ptr, ptr + size, memoryview(buf).cast("B"), 0))

    def host_unregister(self, ptr):
        self.host_maps = [m for m in self.host_maps if m[0] != ptr]

    def host_dev_ptr(self, ptr):
        m = next(m for m in self.host_maps if m[0] == ptr)
        va = self._va(m[1] - m[0])
        self.dev_maps.append((va, va + m[1] - m[0], m[2], 0))
        return va

    def host_write(self, ptr, data):
        self._rw(self.host_maps, ptr, len(data), data)

    def host_read(self, ptr, n):
        return self._rw(self.host_maps, ptr, n)

    def managed_alloc(self, size):
        va = self._va(size)
        obj = self.objs[self._new(size)]
        self.dev_maps.append((va, va + size, obj, 0))
        self.host_maps.append((va, va + size, obj, 0))
        return va

    def prefetch(self, va, size, to_gpu):
        self.prefetched.append((va, size, to_gpu))

    def synchronize(self):
        pass

    def last_prefetch_location(self, va, size):
        locations = set()
        for page in range(va, va + size, 4096):
            locations.add(next((self.dev if gpu else -1 for start, n, gpu in reversed(self.prefetched)
                                if start <= page < start + n), -2))
        return locations.pop() if len(locations) == 1 else -2

    def close(self):
        pass


def test_the_small_matrix_allocates_every_path_and_reads_it_back():
    cuda = FakeCuda()
    part, held = canary.run(cuda, canary.MATRIX["small"], 0xC0FFEE, seed=7, log=lambda s: None)
    b = {x["name"]: x for x in part["buffers"]}
    assert all(x["self_check"]["ok"] for x in part["buffers"]) and b["vmm_alias"]["alias_check"]["ok"]
    for name in ("freed_4m", "freed_sub_64k"):
        assert b[name]["state"] == "freed before READY" and int(b[name]["device_va"], 16) in cuda.freed
    assert b["freed_4m"]["standalone"] and b["freed_4m"]["role"] == "standalone" and b["freed_4m"]["block"] == FakeCuda.GRAN
    assert b["freed_sub_64k"]["standalone"]                     # this fake gives every allocation its own block
    sh = b["vmm_shuffled"]
    assert sorted(h["slot"] for h in sh["handles"]) == [0, 1, 2, 3] and sh["holes"] == []
    assert [h["slot"] for h in sh["handles"]] != [0, 1, 2, 3]                # seed 7 shuffles
    ho = b["vmm_holes"]
    assert ho["mapped"] == [["0x0", "0x200000"], ["0x400000", "0x600000"]]
    assert ho["holes"] == [["0x200000", "0x400000"], ["0x600000", "0x800000"]]
    assert b["managed_128k_split"]["prefetched_to_gpu"] == ["0x0", "0x10000"]
    assert b["managed_128k_split"]["self_check"]["where"] == "host, before any prefetch"
    assert b["pinned_4k"]["host_ptr"] and b["registered_64k"]["host_ptr"]
    # a record found through a shuffled handle names its slot's offset in the reservation, not the handle's own
    h = next(x for x in sh["handles"] if x["slot"] == 2)
    data = cuda.dtoh(int(h["va"], 16), 64)
    assert R.decode(data).offset == 2 * FakeCuda.GRAN
    canary.release(cuda, held)
    assert cuda.handles == {} and cuda.reserved == []


def test_a_write_that_does_not_land_fails_the_self_check_and_the_program_does_not_hold(tmp_path, monkeypatch):
    """A buffer that does not read back as written must stop the session before READY: otherwise the capture would
    test the canary, not the tool."""
    first = {}

    class Corrupt(FakeCuda):
        def mem_alloc(self, size):
            va = super().mem_alloc(size)
            if "va" not in first:
                first["va"] = va
                self.corrupt = (va, va + size)
            return va
    monkeypatch.setattr(canary, "Cuda", lambda path, **kw: Corrupt())
    monkeypatch.setattr(canary, "_wait", lambda: pytest.fail("held a failed canary"))
    lib = tmp_path / "libcuda.so"
    lib.write_bytes(b"fake")
    man = tmp_path / "canary.json"
    assert canary.main(["--libcuda", str(lib), "--manifest", str(man), "--matrix", "small"]) == 2
    doc = json.loads(man.read_text())
    assert doc["self_check_ok"] is False and doc["buffers"][0]["self_check"]["bad"][0]["verdict"] == "zero"


def test_the_manifest_records_the_selected_gpu_and_buffer_checks(tmp_path, monkeypatch, capsys):
    cuda = FakeCuda()
    cuda.pci = "0000:42:00.0"
    cuda.uuid = "gpu-12345678-1234-5678-9abc-123456789abc"
    monkeypatch.setattr(canary, "Cuda", lambda path, **kw: cuda)
    monkeypatch.setattr(canary, "_wait", lambda: "test")
    lib = tmp_path / "libcuda.so"
    lib.write_bytes(b"fake")
    man = tmp_path / "canary.json"
    assert canary.main(["--libcuda", str(lib), "--manifest", str(man), "--matrix", "small", "--seed", "3"]) == 0
    out = capsys.readouterr().out
    assert "READY manifest=" in out and "RELEASED (test)" in out
    doc = json.loads(man.read_text())
    assert doc["schema"] == "nvf-canary/2" and doc["self_check_ok"] and doc["seed"] == 3
    assert doc["libcuda"]["sha256"] and doc["vmm_granularity"] == FakeCuda.GRAN
    assert doc["totals"]["buffers"] == len(canary.MATRIX["small"])
    assert doc["device"]["pci"] == cuda.pci and doc["device"]["uuid"] == cuda.uuid
    for b in doc["buffers"]:
        assert {"id", "name", "kind", "size", "device_va", "records", "self_check", "state"} <= set(b)


def test_a_freed_buffer_is_standalone_only_if_no_held_buffer_shares_its_block():
    """Rehearsal 2026-10-22: the driver put a 64 KiB buffer 4 KiB after a held 4 KiB one. Freeing it returns nothing to
    RM, so 'nowhere' cannot be expected of it: the canary measures which kind each freed buffer is."""
    cuda = FakeCuda(suballoc=True)
    part, held = canary.run(cuda, canary.MATRIX["small"], 0xC0FFEE, seed=7, log=lambda s: None)
    b = {x["name"]: x for x in part["buffers"]}
    assert b["freed_4m"]["standalone"] and b["freed_4m"]["shares_block_with"] == []
    sub = b["freed_sub_64k"]
    assert not sub["standalone"] and sub["role"] == "residue"
    assert "malloc_4k" in sub["shares_block_with"]
    assert int(sub["device_va"], 16) - int(b["malloc_4k"]["device_va"], 16) == 4096
    # measured from the VAs, whatever the matrix expected
    assert canary._standalone(0x200000, 4096, 0x200000, [])["standalone"]
    assert not canary._standalone(0x201000, 4096, 0x200000, [])["standalone"]          # unaligned base
    held_alias = [{"name": "v", "state": "held", "device_va": "0x0", "size": 4096, "slot_size": 0x200000,
                   "aliases": ["0x600000"]}]
    assert canary._standalone(0x600000, 0x200000, 0x200000, held_alias)["shares_block_with"] == ["v"]
    assert canary._standalone(0x400000, 0x200000, 0x200000, held_alias)["standalone"]
    held_after = [{"name": "m", "state": "held", "device_va": "0x300000", "size": 4096}]
    after = canary._standalone(0x200000, 4096, 0x200000, held_after)                          # same block, later
    assert after == {"standalone": False, "shares_block_with": ["m"]}
    freed_before = [{"name": "f", "state": "freed before READY", "device_va": "0x200000", "size": 4096}]
    assert canary._standalone(0x200000, 4096, 0x200000, freed_before)["standalone"]   # a freed buffer keeps nothing alive
    canary.release(cuda, held)


class NeighborMigratingCuda(FakeCuda):
    """Dense, unaligned allocations; host access can migrate neighboring pages in a 2 MiB block."""
    def __init__(self):
        super().__init__()
        self.managed_next = 0x7F8000001000
        self.resident, self.events, self.managed_bases = {}, [], []

    def managed_alloc(self, size):
        va = self.managed_next
        self.managed_next += size
        obj = self.objs[self._new(size)]
        self.host_maps.append((va, va + size, obj, 0))
        self.dev_maps.append((va, va + size, obj, 0))
        self.managed_bases.append(va)
        self.resident.update((p, None) for p in range(va, va + size, 4096))
        self.events.append(("allocate", va, size))
        return va

    def _host_touch(self, va, size):
        self.events.append(("host", va, size))
        lo = va // self.GRAN * self.GRAN
        hi = -(-(va + size) // self.GRAN) * self.GRAN
        for page in self.resident:
            if lo <= page < hi:
                self.resident[page] = "cpu"

    def host_write(self, va, data):
        self._host_touch(va, len(data))
        super().host_write(va, data)

    def host_read(self, va, size):
        self._host_touch(va, size)
        return super().host_read(va, size)

    def prefetch(self, va, size, to_gpu):
        self.events.append(("gpu_prefetch" if to_gpu else "cpu_prefetch", va, size))
        super().prefetch(va, size, to_gpu)
        for page in range(va, va + size, 4096):
            self.resident[page] = "gpu" if to_gpu else "cpu"

    def synchronize(self):
        self.events.append(("synchronize",))


def test_neighbor_model_detects_the_original_prefetch_then_host_touch_failure():
    cuda = NeighborMigratingCuda()
    first = cuda.managed_alloc(4096)
    cuda.host_write(first, b"a" * 4096)
    cuda.prefetch(first, 4096, True)
    second = cuda.managed_alloc(128 * 1024)
    cuda.host_write(second, b"b" * (128 * 1024))
    cuda.prefetch(second, 64 * 1024, True)
    assert cuda.resident[first] == "cpu"      # last-prefetch metadata still says GPU
    assert cuda.last_prefetch_location(first, 4096) == cuda.dev


def test_managed_preparation_survives_dense_allocations_and_finishes_all_host_touches_first():
    cuda = NeighborMigratingCuda()
    # Include a host-only allocation after the two small-matrix managed buffers.
    matrix = [b for b in canary.MATRIX["small"] if b["kind"] == "managed"] + [
        {"name": "host_control", "kind": "managed", "size": 4096, "residency": "host"}]
    part, held = canary.run(cuda, matrix, 42, seed=1, log=lambda s: None)
    first_prefetch = next(i for i, e in enumerate(cuda.events) if e[0].endswith("prefetch"))
    assert all(e[0] not in ("allocate", "host") for e in cuda.events[first_prefetch:])
    gpu_start = next(i for i, e in enumerate(cuda.events) if e[0] == "gpu_prefetch")
    assert all(e[0] != "cpu_prefetch" for e in cuda.events[gpu_start:])
    assert cuda.events[-1] == ("synchronize",)
    spans = []
    for b in part["buffers"]:
        va, size = int(b["device_va"], 16), b["size"]
        alloc = b["managed_allocation"]
        lo, hi = (int(x, 16) for x in alloc["isolated_span"])
        base = int(alloc["base"], 16)
        assert lo == va and lo % cuda.GRAN == hi % cuda.GRAN == 0
        assert base <= lo < va + size <= hi <= base + alloc["size"]
        assert alloc["payload_offset"] == va - base > 0
        spans.append((lo, hi))
        gpu_end = {"gpu": size, "split": size // 2, "host": 0}[b["residency"]]
        assert all(cuda.resident[va + off] == ("gpu" if off < gpu_end else "cpu")
                   for off in range(0, size, 4096))
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    assert part["managed_preparation"]["prefetch_synchronized"]
    assert part["managed_preparation"]["residency_observed"] is False
    # A later CPU touch in a different buffer cannot undo the 4 KiB GPU buffer.
    cuda.host_read(int(part["buffers"][-1]["device_va"], 16), 64)
    assert cuda.resident[int(part["buffers"][0]["device_va"], 16)] == "gpu"
    canary.release(cuda, held)
    assert set(cuda.freed) == set(cuda.managed_bases)       # never free an interior payload pointer


@pytest.mark.parametrize("size", [4096, 2 * canary.MiB, 2 * canary.MiB + 4096])
@pytest.mark.parametrize("offset", [0, 4096, canary.MANAGED_BLOCK - 4096])
def test_managed_isolation_contains_the_whole_payload_block_span(size, offset):
    cuda = NeighborMigratingCuda()
    cuda.managed_next = 0x7F8000000000 + offset
    va, alloc = canary._managed_allocate(cuda, size)
    base = int(alloc["base"], 16)
    lo, hi = (int(x, 16) for x in alloc["isolated_span"])
    assert lo == va and lo % canary.MANAGED_BLOCK == hi % canary.MANAGED_BLOCK == 0
    assert base <= lo < va + size <= hi <= base + alloc["size"]


@pytest.mark.parametrize("failure", ["synchronize", "wrong_destination"])
def test_failed_final_managed_preparation_cannot_publish_ready(failure, tmp_path, monkeypatch, capsys):
    class Failed(FakeCuda):
        def synchronize(self):
            if failure == "synchronize":
                raise canary.CudaError("prefetch synchronization failed")

        def last_prefetch_location(self, va, size):
            return -2 if failure == "wrong_destination" else super().last_prefetch_location(va, size)

    monkeypatch.setattr(canary, "Cuda", lambda path, **kw: Failed())
    monkeypatch.setattr(canary, "_wait", lambda: pytest.fail("held after failed preparation"))
    manifest = tmp_path / "manifest.json"
    with pytest.raises(RuntimeError):
        canary.main(["--libcuda", "unused", "--manifest", str(manifest), "--matrix", "small"])
    assert not manifest.exists() and "READY manifest=" not in capsys.readouterr().out


@pytest.mark.parametrize("failure", ["address_range", "vmm_create", "vmm_reserve", "vmm_map"])
def test_partial_canary_setup_releases_every_acquired_resource(monkeypatch, failure):
    cuda = FakeCuda()
    matrix = [{"kind": "cumemalloc", "name": "small", "size": 4096},
              {"kind": "vmm", "name": "mapped", "layout": "packed", "handles": [4096, 4096]}]
    method = getattr(cuda, failure)
    calls = 0

    def fail(*args):
        nonlocal calls
        calls += 1
        if calls == (2 if failure in ("vmm_create", "vmm_map") else 1):
            raise canary.CudaError("synthetic setup failure")
        return method(*args)

    monkeypatch.setattr(cuda, failure, fail)
    with pytest.raises(canary.CudaError, match="synthetic setup failure"):
        canary.run(cuda, matrix, 1, 1, log=lambda _: None)
    assert not cuda.dev_maps and not cuda.handles and not cuda.reserved


@pytest.mark.parametrize("failure", ["setup", "publish", "wait"])
def test_canary_main_closes_its_context_and_frees_buffers_on_errors(tmp_path, monkeypatch, failure):
    cuda = FakeCuda()
    closed = []
    monkeypatch.setattr(cuda, "close", lambda: closed.append(True))
    monkeypatch.setattr(canary, "Cuda", lambda *args, **kw: cuda)
    monkeypatch.setitem(canary.MATRIX, "small", [{"kind": "cumemalloc", "name": "tiny", "size": 4096}])

    def fail(*args, **kw):
        raise RuntimeError("synthetic failure")

    owner, name = {"setup": (cuda, "address_range"), "publish": (canary, "publish_manifest"),
                   "wait": (canary, "_wait")}[failure]
    monkeypatch.setattr(owner, name, fail)
    with pytest.raises(RuntimeError, match="synthetic failure"):
        canary.main(["--libcuda", "unused", "--manifest", str(tmp_path / "canary.json"), "--matrix", "small"])
    assert closed == [True] and not cuda.dev_maps


def test_canary_manifest_is_never_overwritten_and_is_private(tmp_path, monkeypatch):
    path = tmp_path / "canary.json"
    canary.publish_manifest(path, {"run": 1})
    original = path.read_bytes()
    assert path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        canary.publish_manifest(path, {"run": 2})
    assert path.read_bytes() == original and list(tmp_path.iterdir()) == [path]
    monkeypatch.setattr(canary, "Cuda", lambda *a, **kw: pytest.fail("opened CUDA for an existing manifest"))
    with pytest.raises(SystemExit) as exc:
        canary.main(["--libcuda", "unused", "--manifest", str(path)])
    assert exc.value.code == 2


@pytest.mark.parametrize("field,value", [("self_check_ok", "false"), ("self_check_ok", 1),
                                        ("pid", True), ("pid", 0), ("pid", "123"),
                                        ("run_id", True), ("run_id", "-1"), ("run_id", "0x10000000000000000")])
def test_manifest_refuses_invalid_success_and_identity_fields(field, value):
    from nvf_acquisition.canary_manifest import validate_manifest
    doc = {"schema": "nvf-canary/2", "self_check_ok": True, "pid": 123, "run_id": "0x1",
           "buffers": [{"id": 1, "kind": "cumemalloc", "size": 4096}]}
    doc[field] = value
    with pytest.raises(ValueError):
        validate_manifest(doc)
