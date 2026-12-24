"""Stage 4 PR 4-2b-2: nvf-rmread, the framebuffer reader through RM's memmgrMemRead (tools/acquire/rmread).

Three parts are tested here, none of them on a GPU:
  - the layout writer (nvforensics/rm/rmread_layout.py): its values at the audited tags against the audit's numbers
    (docs/AUDIT_2026-10-26_NVFBCE.md §5, read from source and ISF), its refusals;
  - the tool's layout reader (nvf_rmread_layoutfile.h) on what the writer writes, and on files it must refuse;
  - the module's checks (nvf_rmread_chase.h), compiled into tools/acquire/rmread/nvf_rmread_harness.c and run over
    synthetic RM objects laid out with each tag's matrix ISF (nvforensics.rm.synth): what SETUP would record, and a
    refusal for every way RM's objects can fail to be what the reader expects.
The kernel module and the tool are compiled against the kernels' and the tags' headers where those are installed.
What only the box shows (RM's calls, the copy engine, the lock order at run time) is B1's (docs/runs)."""
from __future__ import annotations

import os
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from .support.host_synth import X86Builder
from nvforensics.isf import Isf
from nvf_acquisition import rmread_layout as rl
from .support.rm_synth import RmSynth
from nvf_acquisition.tables import RmTables

from .conftest import ROOT
from .support.profile_fixture import _pack

SRC = ROOT / "tools" / "acquire" / "rmread"
MATRIX = ROOT / "tests" / "fixtures" / "isf"
AUDITED = ("550.163.01", "570.133.07", "580.178.04")
GIB, MIB = 1 << 30, 1 << 20
FB = 12 * GIB                     # the box's RTX 3060
RSVD = 256 * MIB
META = {"tag": None, "profile": "synthetic", "profile_json_sha256": "0" * 64, "isf_sha256": "1" * 64,
        "rm_tables_sha256": "2" * 64, "nvrm_id": "NVIDIA UNIX Open Kernel Module for x86_64  test",
        "flavor": "open", "arch": "x86_64", "build": "Release", "writer_sha256": "3" * 64}


def _cc() -> str:
    cc = shutil.which("gcc") or shutil.which("cc")
    if cc is None:
        pytest.skip("no C compiler: the harness and the builds need one")
    return cc


@pytest.fixture(scope="module")
def harness(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("rmread") / "nvf_rmread_harness"
    subprocess.run([_cc(), "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(out),
                    str(SRC / "nvf_rmread_harness.c")], check=True)
    return out


def _run(harness: Path, *args) -> tuple[int, str]:
    r = subprocess.run([str(harness), *map(str, args)], capture_output=True, text=True)
    return r.returncode, r.stdout


def _layout_file(tmp: Path, tag: str, values: dict | None = None) -> Path:
    v = values if values is not None else rl.layout(Isf.load(MATRIX / f"nvidia-{tag}.json.gz"), RmTables(tag))
    p = tmp / f"layout-{tag}.txt"
    p.write_text(rl.render(v, {**META, "tag": tag}))
    return p


# ---------------------------------------------------------------------------------------------- the writer
# the audit's numbers (§5 and the rows A.2/A.3), read from source and the matrix ISFs at the three tags [D]
AUDIT = {
    "550.163.01": {"objgpu.pMemoryManager": 0x16b8, "memmgr.pCeUtils": 0x810, "memdesc.Size": 0x28,
                   "memdesc._addressSpace": 0x68, "transfer_surface.size": 0x10, "objsys.pGpuMgr": 0x1f8,
                   "objgpumgr.gpuHandleIDList": 0x3e650, "memmgr.Ram.fbTotalMemSizeMb": 0xb98 + 8,
                   "memmgr.Ram.numFBRegions": 0xb98 + 0x30, "memmgr.Ram.fbRegion": 0xb98 + 0x38, "pmd": 0x348},
    "570.133.07": {"objgpu.pMemoryManager": 0x1810, "memmgr.pCeUtils": 0x2f0, "memdesc.Size": 0x30,
                   "memdesc._addressSpace": 0x70, "transfer_surface.size": 0x20, "objsys.pGpuMgr": 0x1e0,
                   "objgpumgr.gpuHandleIDList": 0x3ed50, "memmgr.Ram.fbTotalMemSizeMb": 0x670 + 8,
                   "memmgr.Ram.numFBRegions": 0x670 + 0x30, "memmgr.Ram.fbRegion": 0x670 + 0x38, "pmd": 0x148},
    "580.178.04": {"objgpu.pMemoryManager": 0x1950, "memmgr.pCeUtils": 0x498, "memdesc.Size": 0x30,
                   "memdesc._addressSpace": 0x70, "transfer_surface.size": 0x20, "objsys.pGpuMgr": 0x1d8,
                   "objgpumgr.gpuHandleIDList": 0x3ef58, "memmgr.Ram.fbTotalMemSizeMb": 0x820 + 8,
                   "memmgr.Ram.numFBRegions": 0x820 + 0x30, "memmgr.Ram.fbRegion": 0x820 + 0x38, "pmd": 0x108},
}
COMMON = {"resref.pResource": 8, "memdesc.pGpu": 0, "gpu_handle_id.size": 16, "gpu_handle_id.pGpu": 0,
          "fb_region.size": 40, "fb_region.base": 0, "fb_region.limit": 8, "fb_region.bRsvdRegion": 0x18,
          "fb_region.bProtected": 0x22, "memmgr.Ram.fbRegion.count": 16, "transfer_surface.pMemDesc": 0,
          "transfer_surface.offset": 8, "nvoc.rtti.OBJSYS": 0, "nvoc.rtti.OBJGPU": 0, "nvoc.rtti.MemoryManager": 0,
          "nvoc.rtti.CeUtils": 0, "nvoc.rtti_classdef": 0, "nvoc.classinfo_size": 0, "nvoc.classinfo_classid": 4,
          "nvoc.classid_shift": 0, "nvoc.classid_bits": 32, "classid.OBJSYS": 0x40e2c8, "classid.OBJGPU": 0x7ef3cb,
          "classid.MemoryManager": 0x22ad47, "classid.CeUtils": 0x8b8bae, "classid.OBJGPUMGR": 0xcf1b25,
          "classid.PhysicalMemory": 0x5fccf2, "const.RMAPI_LOCK_FLAGS_WRITE": 0, "const.GPUS_LOCK_FLAGS_NONE": 0,
          "const.RM_LOCK_MODULES_MEM": 0x2000, "const.TRANSFER_FLAGS_PREFER_CE": 0x40, "const.ADDR_FBMEM": 2,
          "tool.PTE_KIND_PITCH": 0, "tool.RM_PAGE_SIZE_HUGE": 2 * MIB}


@pytest.mark.parametrize("tag", AUDITED)
def test_the_layout_holds_the_audits_numbers_at_each_audited_tag(tag):
    v = rl.layout(Isf.load(MATRIX / f"nvidia-{tag}.json.gz"), RmTables(tag))
    want = {**COMMON, **AUDIT[tag]}
    pmd = want.pop("pmd")                            # Memory.pMemDesc past the RsResource base (audit K2.10)
    assert {k: v[k] for k in want} == want
    assert v["physmem.pMemDesc"] - v["physmem.RsResource"] == pmd
    assert len(v) == 61


def test_the_layout_refuses_the_tags_the_reader_cannot_read():
    with pytest.raises(rl.LayoutRefused, match="no member CeUtils.__nvoc_rtti"):
        rl.layout(Isf.load(MATRIX / "nvidia-515.105.01.json.gz"), RmTables("515.105.01"))
    with pytest.raises(rl.LayoutRefused, match="TRANSFER_FLAGS_PREFER_CE: memmgrMemRead takes no CE preference"):
        rl.layout(Isf.load(MATRIX / "nvidia-535.309.01.json.gz"), RmTables("535.309.01"))


@pytest.mark.parametrize("change", ["u32_elements", "not_an_array"])
def test_the_layout_refuses_a_pte_array_that_is_not_8_byte_addresses(change):
    """G2 #7 (the Stage 4 gate's mutation run): the module reads _pteArray[0] as a u64 physical address; an ISF where
    it is an array of 4-byte elements, or no array, was accepted with the element-size check inverted."""
    import copy

    nv = Isf.load(MATRIX / "nvidia-570.133.07.json.gz")
    data = copy.deepcopy(nv.data)
    f = data["user_types"]["MEMORY_DESCRIPTOR"]["fields"]["_pteArray"]
    if change == "u32_elements":
        f["type"] = {"kind": "array", "count": 1, "subtype": {"kind": "base", "name": "unsigned int"}}
    else:
        f["type"] = {"kind": "base", "name": "unsigned long long"}
    with pytest.raises(rl.LayoutRefused, match=r"MEMORY_DESCRIPTOR\._pteArray is not an array of 8-byte addresses"):
        rl.layout(Isf(data), RmTables("570.133.07"))


def test_the_layout_takes_595s_classid_bitfield():
    v = rl.layout(Isf.load(MATRIX / "nvidia-615.78.08.json.gz"), RmTables("615.78.08"))
    assert (v["nvoc.classid_shift"], v["nvoc.classid_bits"]) == (0, 24)


def test_write_takes_an_audited_profile_and_refuses_another_tag_and_an_existing_file(tmp_path, harness):
    p = _pack(tmp_path / "p570")
    out = rl.write(p.root, tmp_path / "l570.txt")
    rc, txt = _run(harness, "layout", out)
    assert rc == 0 and txt.startswith("ok\n")
    got = dict(ln.split(" ", 1) for ln in txt.splitlines()[1:])
    want = rl.layout(Isf.load(p.path("isf")), RmTables(p.tag, path=p.path("rm_tables")))
    assert {k: int(got[k], 16) for k in want} == want
    assert (got["meta.tag"], got["meta.flavor"], got["meta.arch"], got["meta.build"]) == \
        ("570.133.07", "open", "x86_64", "Release")
    with pytest.raises(rl.LayoutRefused, match="exists: a layout is written once"):
        rl.write(p.root, out)
    q = _pack(tmp_path / "p575", "575.64.05")
    with pytest.raises(rl.LayoutRefused, match=r"tag 575.64.05: the RM calls nvf-rmread makes are audited at "
                                               r"550.163.01, 570.133.07, 580.178.04, 595.71.05 only"):
        rl.write(q.root, tmp_path / "l575.txt")
    assert not (tmp_path / "l575.txt").exists()
    assert rl.main([str(p.root), "-o", str(tmp_path / "again.txt")]) == 0
    assert rl.main([str(q.root), "-o", str(tmp_path / "no.txt")]) == 1


def test_the_layout_refuses_a_value_its_field_cannot_hold(monkeypatch):
    t = RmTables("570.133.07")
    monkeypatch.setitem(t.rmread["values"], "RM_LOCK_MODULES_MEM", 1 << 32)
    with pytest.raises(rl.LayoutRefused, match="const.RM_LOCK_MODULES_MEM = 0x100000000 does not fit"):
        rl.layout(Isf.load(MATRIX / "nvidia-570.133.07.json.gz"), t)


def test_write_refuses_a_profile_without_its_nvrm_id(tmp_path):
    import json
    p = _pack(tmp_path / "p")
    doc = json.loads((p.root / "profile.json").read_text())
    doc["nvrm_id"] = ""
    (p.root / "profile.json").write_text(json.dumps(doc))
    with pytest.raises(rl.LayoutRefused, match="meta.nvrm_id is '': the layout file needs it as one line of text"):
        rl.write(p.root, tmp_path / "l.txt")
    assert not (tmp_path / "l.txt").exists()


def test_the_tools_keys_are_the_writers(harness):
    rc, txt = _run(harness, "keys")
    v = rl.layout(Isf.load(MATRIX / "nvidia-570.133.07.json.gz"), RmTables("570.133.07"))
    assert rc == 0 and sorted(txt.split()) == sorted(v)


# ---------------------------------------------------------------------------------------------- the layout reader
@pytest.mark.parametrize("edit, why", [
    (lambda s: s.replace("nvf-rmread-layout 2", "nvf-rmread-layout 3"), 'is not "nvf-rmread-layout 2"'),
    (lambda s: s + "memdesc.Size 0x30\n", "repeated key memdesc.Size"),
    (lambda s: s + "memdesc.Sizes 0x30\n", "unknown key memdesc.Sizes"),
    (lambda s: s + "meta.colour blue\n", "unknown meta meta.colour"),
    (lambda s: s.replace("\nmemdesc.Size 0x30\n", "\n"), "no memdesc.Size"),
    (lambda s: s.replace("\nmeta.build Release\n", "\n"), "no meta.build"),
    (lambda s: s.replace("\nmemdesc.Size 0x30\n", "\nmemdesc.Size 0X30\n"), "is not 0x<lowercase hex>"),
    (lambda s: s.replace("\nmemdesc.Size 0x30\n", "\nmemdesc.Size 48\n"), "is not 0x<lowercase hex>"),
    (lambda s: s.replace("\nmemdesc.Size 0x30\n", "\nmemdesc.Size 0x3A\n"), "is not 0x<lowercase hex>"),
    (lambda s: s.replace("\nmemdesc.Size 0x30\n", "\nmemdesc.Size 0x100000000\n"), "does not fit a u32"),
    (lambda s: s.replace("\nmemdesc.Size 0x30\n", "\nmemdesc.Size  0x30\n"), "is not 0x<lowercase hex>"),
    (lambda s: s.rstrip("\n"), "a line without its newline"),
    (lambda s: s + "\n", 'not "key value"'),
])
def test_the_layout_reader_refuses_a_file_that_is_not_exactly_the_writers(tmp_path, harness, edit, why):
    p = _layout_file(tmp_path, "570.133.07")
    p.write_text(edit(p.read_text()))
    rc, txt = _run(harness, "layout", p)
    assert rc == 1 and txt.startswith("refused: ") and why in txt, txt


# ---------------------------------------------------------------------------------------------- the chase
def _mem_file(kb: X86Builder, path: Path) -> Path:
    segs = list(kb._segs)
    with open(path, "wb") as f:
        f.write(b"NVFMEM01" + struct.pack("<Q", len(segs)))
        for va, size, pa in segs:
            f.write(struct.pack("<QQQ", va, size, pa))
        f.write(struct.pack("<Q", len(kb.mem)) + bytes(kb.mem))
    return path


class World:
    """RM's objects as the reader finds them on one GPU: OBJSYS, OBJGPUMGR, the OBJGPU and its MemoryManager with a
    CeUtils and an FB region table, and the tool's NV01_MEMORY_LOCAL_PHYSICAL (a PhysicalMemory and its contiguous
    ADDR_FBMEM descriptor from heapBase), each with the RTTIs NVOC gives it, laid out with the tag's matrix ISF."""

    def __init__(self, tag: str, heap_base: int = 0, protected: int | None = None):
        self.tag = tag
        self.isf = nv = Isf.load(MATRIX / f"nvidia-{tag}.json.gz")
        self.tables = t = RmTables(tag)
        self.kb = kb = X86Builder()
        self.rs = rs = RmSynth(nv, kb, t)
        ids = t.nvoc_class_ids
        self.regions = [(0, FB - RSVD - 1, False), (FB - RSVD, FB - 1, True)]
        self.g = g = rs.gpu(t, chip="GA106", pci_ids=(0x10de, 0x2504, 0x1458, 0x4074), fb_size=FB,
                            regions=self.regions)
        self.g_psys = kb.alloc_ktext(8, 8)
        self.lists = rs.gpu_lists(t, [g], g_psys=self.g_psys, nv_linux_devices=None)
        for cls, obj in (("OBJSYS", self.lists["objsys"]), ("OBJGPUMGR", self.lists["gpu_mgr"]),
                         ("OBJGPU", g["objgpu"]), ("MemoryManager", g["memory_manager"])):
            rs.classdef(cls, ids[cls])
            rs.stamp(cls, obj)
        self.ce = rs.nvoc_object("CeUtils", ids["CeUtils"])
        kb.put(nv, g["memory_manager"], "MemoryManager", "pCeUtils", self.ce)
        if protected is not None:
            off, ty = nv.member("MemoryManager", "Ram.fbRegion")
            kb.put(nv, g["memory_manager"] + off + protected * nv.type_size(ty["subtype"]), "FB_REGION_DESCRIPTOR",
                   "bProtected", 1)
        self.heap_base = heap_base
        self.size = FB - heap_base
        self.md = rs.memdesc(aspace=t.addr("FBMEM"), size=self.size, ptes=[heap_base & ~0xFFF],
                             flags=t.contiguous_mask, adjust=heap_base & 0xFFF)
        kb.put(nv, self.md, "MEMORY_DESCRIPTOR", "pGpu", g["objgpu"])
        self.pres = rs.obj("PhysicalMemory", ids["PhysicalMemory"])
        rs.memory(self.pres, "PhysicalMemory", md=self.md)
        self.physmem = self.pres - dict(rs._rels["PhysicalMemory"])["RsResource"]
        self.resref = rs.ref(0xCE100003, ids["PhysicalMemory"], self.pres) + nv.sizeof("MapNode")
        self.read_end = FB - RSVD
        # what stands for nvidia.ko's memory: the synthetic heap, where RmSynth puts the class defs and RTTIs (the
        # kernel image window, kb.alloc_ktext, lies outside it)
        heap = [va for va, size, pa in kb._segs if size == len(kb.mem)][0]
        self.setup = {"g_pSys": self.g_psys, "resref": self.resref, "fb_size": self.size,
                      "gpu_id": g["gpu_id"],
                      "read_end": self.read_end, "module_lo": heap, "module_hi": heap + len(kb.mem),
                      "ram_lo": heap, "ram_hi": heap + len(kb.mem)}

    def classdef(self, cls: str) -> int:
        return self.rs.classdef(cls)

    def put(self, va: int, t: str, f: str, v: int) -> None:
        self.kb.put(self.isf, va, t, f, v)

    def run(self, tmp: Path, harness: Path, *reads, layout: Path | None = None, pokes=(), **setup) -> tuple[int, str]:
        mem = _mem_file(self.kb, tmp / "mem.bin")
        lay = layout or _layout_file(tmp, self.tag)
        s = {**self.setup, **setup}
        lines = [f"{k} {v:#x}" for k, v in s.items()]
        lines += [f"classdef.{c} {self.classdef(c):#x}" for c in rl.CLASSES]
        sp = tmp / "setup.txt"
        sp.write_text("\n".join(lines) + "\n")
        poke = [x for va, v in pokes for x in ("poke", f"{va:#x}", f"{v:#x}")]
        return _run(harness, "chase", mem, lay, sp, *poke, *[f"{x:#x}" for r in reads for x in r])


def _out(txt: str) -> dict:
    lines = txt.splitlines()
    assert lines[0] == "ok", txt
    d = {}
    for ln in lines[1:]:                        # the harness prints with glibc: %#llx of 0 is "0"
        k, *rest = ln.split()
        if k in ("region", "read"):
            d.setdefault(k, []).append([x if x in ("ok", "refused:") else int(x, 0) for x in rest[:5]])
        else:
            d[k] = int(rest[0], 0)
    return d


@pytest.mark.parametrize("tag", AUDITED + ("615.78.08",))
def test_setup_finds_rms_objects_by_their_rtti(tmp_path, harness, tag):
    w = World(tag, heap_base=0x200800)
    rc, txt = w.run(tmp_path, harness, (w.heap_base, 16 * MIB), (w.read_end - MIB, MIB))
    assert rc == 0, txt
    o = _out(txt)
    assert {k: o[k] for k in ("objsys", "gpumgr", "objgpu", "memmgr", "ceutils", "physmem", "memdesc")} == {
        "objsys": w.lists["objsys"], "gpumgr": w.lists["gpu_mgr"], "objgpu": w.g["objgpu"],
        "memmgr": w.g["memory_manager"], "ceutils": w.ce, "physmem": w.physmem, "memdesc": w.md}
    assert (o["fb_size"], o["desc_base"], o["fb_total_mb"], o["ngpus"], o["nregions"]) == \
        (w.size, 0x200800, FB // MIB, 1, 2)
    assert o["region"] == [[0, 0, FB - RSVD - 1, 0, 0], [1, FB - RSVD, FB - 1, 1, 0]]
    # the descriptor offset memmgrMemRead is given is the physical address less the descriptor's start
    assert o["read"] == [[w.heap_base, 16 * MIB, "ok", 0], [w.read_end - MIB, MIB, "ok", w.read_end - MIB - w.heap_base]]


def _plant(w: World, what: str) -> dict:
    """One way RM's objects are not what the reader expects; returns setup overrides."""
    nv, g, t = w.isf, w.g, w.tables
    mm = g["memory_manager"]
    if what == "objgpu_class":                  # the GPU list's object is a MemoryManager
        w.kb.w64(g["objgpu"], int.from_bytes(w.kb.mem[w.kb.pa(mm):w.kb.pa(mm) + 8], "little"))
    elif what == "class_id":
        w.put(w.classdef("MemoryManager") + nv.field_offset("NVOC_CLASS_DEF", "classInfo"), "NVOC_CLASS_INFO",
              "classId", 0x123456)
    elif what == "not_physmem":                 # the handle names a VideoMemory
        pres = w.rs.obj("VideoMemory", t.nvoc_class_ids["VideoMemory"])
        w.rs.memory(pres, "VideoMemory", md=w.md)
        return {"resref": w.rs.ref(0xCE100004, t.nvoc_class_ids["VideoMemory"], pres) + nv.sizeof("MapNode")}
    elif what == "wrong_part":                  # pResource names the Memory part of the PhysicalMemory
        mem = w.rs.base_of(w.pres, "PhysicalMemory", "Memory")
        return {"resref": w.rs.ref(0xCE100005, t.nvoc_class_ids["PhysicalMemory"], mem) + nv.sizeof("MapNode")}
    elif what == "pgpu":
        w.put(w.md, "MEMORY_DESCRIPTOR", "pGpu", mm)
    elif what == "size":
        w.put(w.md, "MEMORY_DESCRIPTOR", "Size", w.size - 0x1000)
    elif what == "aspace":
        w.put(w.md, "MEMORY_DESCRIPTOR", "_addressSpace", t.addr("SYSMEM"))
    elif what == "contig":
        w.put(w.md, "MEMORY_DESCRIPTOR", "_flags", 0)
    elif what == "no_ce":
        w.put(mm, "MemoryManager", "pCeUtils", 0)
    elif what == "ce_class":                    # pCeUtils points at the Heap
        w.put(mm, "MemoryManager", "pCeUtils", g["heap"])
    elif what == "no_gpu":
        w.put(w.lists["gpu_mgr"], "OBJGPUMGR", "numGpuHandles", 0)
    elif what == "regions":
        w.kb.put(nv, mm, "MemoryManager", "Ram.numFBRegions", 17)
    elif what == "region_order":
        off, ty = nv.member("MemoryManager", "Ram.fbRegion")
        w.put(mm + off, "FB_REGION_DESCRIPTOR", "limit", 0)
        w.put(mm + off, "FB_REGION_DESCRIPTOR", "base", MIB)
    elif what == "small_class":                 # MemoryManager's classInfo.size ends before pCeUtils
        w.put(w.classdef("MemoryManager") + nv.field_offset("NVOC_CLASS_DEF", "classInfo"), "NVOC_CLASS_INFO",
              "size", nv.member_offset("MemoryManager", "pCeUtils"))
    elif what == "rtti_outside":                # OBJGPU's RTTI pointer names a copy outside nvidia.ko
        rtti = int.from_bytes(w.kb.mem[w.kb.pa(g["objgpu"]):w.kb.pa(g["objgpu"]) + 8], "little")
        n = nv.sizeof("NVOC_RTTI")
        copy = w.kb.alloc_ktext(n, 16)
        w.kb.write(copy, bytes(w.kb.mem[w.kb.pa(rtti):w.kb.pa(rtti) + n]))
        w.kb.w64(g["objgpu"], copy)
    elif what == "regions_overlap":
        off, ty = nv.member("MemoryManager", "Ram.fbRegion")
        w.put(mm + off + nv.type_size(ty["subtype"]), "FB_REGION_DESCRIPTOR", "base", FB - RSVD - 0x1000)
    elif what == "table_short":                 # the table ends before the descriptor does
        off, ty = nv.member("MemoryManager", "Ram.fbRegion")
        w.put(mm + off + nv.type_size(ty["subtype"]), "FB_REGION_DESCRIPTOR", "limit", FB - RSVD + MIB - 1)
    elif what == "base_part":                   # OBJSYS's RTTI is a base part's (offset not 0)
        rtti = int.from_bytes(w.kb.mem[w.kb.pa(w.lists["objsys"]):w.kb.pa(w.lists["objsys"]) + 8], "little")
        w.put(rtti, "NVOC_RTTI", "offset", 8)
    elif what == "g_psys":
        return {"g_pSys": 0xffffffffdead0000}
    elif what == "stale_handle":                # the resource ref reads nothing
        return {"resref": 0xffffffffdead0000}
    elif what == "end":
        return {"read_end": w.heap_base + w.size + 0x1000}
    # G4 (R-b A-L4): the checks no case turned red
    elif what == "too_many_gpus":               # more handles than the list holds (the module's gpus[] on its stack)
        n = rl.layout(nv, t)["objgpumgr.gpuHandleIDList.count"]
        w.put(w.lists["gpu_mgr"], "OBJGPUMGR", "numGpuHandles", n + 1)
    elif what == "resource_rtti_outside":       # the resource's RTTI pointer names a copy outside nvidia.ko
        slot = w.pres + rl.layout(nv, t)["nvoc.rtti.RsResource"]
        rtti = int.from_bytes(w.kb.mem[w.kb.pa(slot):w.kb.pa(slot) + 8], "little")
        n = nv.sizeof("NVOC_RTTI")
        copy = w.kb.alloc_ktext(n, 16)
        w.kb.write(copy, bytes(w.kb.mem[w.kb.pa(rtti):w.kb.pa(rtti) + n]))
        w.kb.w64(slot, copy)
    elif what == "pres_below_its_offset":       # a resource address below its own RsResource offset: no object
        lay = rl.layout(nv, t)
        slot = w.pres + lay["nvoc.rtti.RsResource"]
        rtti = int.from_bytes(w.kb.mem[w.kb.pa(slot):w.kb.pa(slot) + 8], "little")
        page = w.kb.pa(w.kb.alloc(0x1000, 0x1000))
        w.kb._segs.append((0, 0x1000, page))    # low memory that reads, for the plant only
        low = 0x10
        w.kb.mem[page + low + lay["nvoc.rtti.RsResource"]:page + low + lay["nvoc.rtti.RsResource"] + 8] = \
            rtti.to_bytes(8, "little")
        w.kb.w64(w.resref + lay["resref.pResource"], low)
    elif what == "resource_wrong_offset": # keep the offset check covered on normal RAM
        lay = rl.layout(nv, t)
        slot = w.pres + lay["nvoc.rtti.RsResource"]
        rtti = int.from_bytes(w.kb.mem[w.kb.pa(slot):w.kb.pa(slot) + 8], "little")
        w.put(rtti, "NVOC_RTTI", "offset", lay["physmem.RsResource"] + 1)
    elif what == "physmem_small":               # PhysicalMemory's classInfo.size ends at its RsResource part
        w.put(w.classdef("PhysicalMemory") + nv.field_offset("NVOC_CLASS_DEF", "classInfo"), "NVOC_CLASS_INFO",
              "size", rl.layout(nv, t)["physmem.RsResource"])
    elif what == "size_zero":
        w.put(w.classdef("OBJSYS") + nv.field_offset("NVOC_CLASS_DEF", "classInfo"), "NVOC_CLASS_INFO", "size", 0)
    elif what == "size_too_big":                # one byte over NVF_RMREAD_MAX_OBJECT (nvf_rmread_uapi.h, 1 MiB)
        w.put(w.classdef("OBJSYS") + nv.field_offset("NVOC_CLASS_DEF", "classInfo"), "NVOC_CLASS_INFO", "size",
              (1 << 20) + 1)
    elif what == "desc_wraps":                  # the descriptor's first PTE so high that start + Size wraps
        w.kb.w64(w.md + rl.layout(nv, t)["memdesc._pteArray"], 0xFFFFFFFFFFF00000)
    elif what == "fb_size_zero":
        w.put(w.md, "MEMORY_DESCRIPTOR", "Size", 0)
        return {"fb_size": 0}
    else:
        raise AssertionError(what)
    return {}


@pytest.mark.parametrize("what, why", [
    ("objgpu_class", r"OBJGPU at 0x[0-9a-f]+: its RTTI names class def 0x[0-9a-f]+, not __nvoc_class_def_OBJGPU"),
    ("class_id", "MemoryManager: the class def's classId is 0x123456, the tables' 0x22ad47"),
    ("not_physmem", r"(the resource's RTTI offset is 0x[0-9a-f]+, not a PhysicalMemory's RsResource part|"
                    r"PhysicalMemory at 0x[0-9a-f]+: its RTTI names class def)"),
    ("wrong_part", r"the resource's RTTI offset is 0x[0-9a-f]+, not a PhysicalMemory's RsResource part"),
    ("pgpu", r"the descriptor's pGpu 0x[0-9a-f]+ is none of the 1 GPUs OBJGPUMGR lists"),
    ("size", r"the descriptor's Size 0x[0-9a-f]+ is not RM's memSize"),
    ("aspace", r"the descriptor's _addressSpace is 1, not ADDR_FBMEM \(2\)"),
    ("contig", r"the descriptor is not PHYSICALLY_CONTIGUOUS"),
    ("no_ce", r"MemoryManager.pCeUtils is NULL: memmgrMemRead would copy through the CPU"),
    ("ce_class", r"CeUtils at 0x[0-9a-f]+: its RTTI names class def"),
    ("no_gpu", r"OBJGPUMGR.numGpuHandles is 0"),
    ("regions", r"Ram.numFBRegions is 17 \(the table holds 16\)"),
    ("region_order", r"FB region 0: limit 0(x0)? below base 0x100000"),   # glibc prints 0 as "0"
    ("small_class", r"MemoryManager.pCeUtils at \+0x[0-9a-f]+ lies past the object's classInfo.size"),
    ("base_part", r"OBJSYS at 0x[0-9a-f]+: its RTTI offset is 0x8: a base part, not the object"),
    ("rtti_outside", r"OBJGPU at 0x[0-9a-f]+: its RTTI pointer 0x[0-9a-f]+ is not in nvidia.ko"),
    ("regions_overlap", r"FB region 1 at 0x[0-9a-f]+ is not above region 0's limit"),
    ("table_short", r"the descriptor \[0(x0)?, \+0x300000000\) is not inside the FB region table"),
    ("g_psys", r"g_pSys at 0xffffffffdead0000 does not read"),
    ("stale_handle", r"RsResourceRef.pResource at 0x[0-9a-f]+ does not read"),
    ("end", r"the end 0x[0-9a-f]+ is not inside the descriptor"),
    ("too_many_gpus", r"OBJGPUMGR.numGpuHandles is (\d+) \(the list holds \d+\)"),
    ("resource_rtti_outside", r"the resource's RTTI pointer 0x[0-9a-f]+ is not in nvidia.ko"),
    # The RAM guard now rejects the readable low-address plant before its RTTI is followed.
    ("pres_below_its_offset", r"the RTTI pointer of the resource at 0x10 does not read"),
    ("resource_wrong_offset", r"the resource's RTTI offset is 0x[0-9a-f]+, not a PhysicalMemory's RsResource part"),
    ("physmem_small", r"the RsResource part at \+(0x[0-9a-f]+) lies past PhysicalMemory's size \1"),
    ("size_zero", r"OBJSYS: classInfo.size 0(x0)? is not a size the reader takes"),
    ("size_too_big", r"OBJSYS: classInfo.size 0x100001 is not a size the reader takes"),
    ("desc_wraps", r"the descriptor's range overflows \(start 0xfffffffffff00000"),
    ("fb_size_zero", r"the descriptor's Size 0(x0)? is not RM's memSize 0(x0)?$"),
])
@pytest.mark.parametrize("tag", AUDITED)
def test_setup_refuses_rm_objects_that_are_not_what_the_reader_expects(tmp_path, harness, tag, what, why):
    import re
    w = World(tag)
    over = _plant(w, what)
    rc, txt = w.run(tmp_path, harness, **over)
    assert rc == 1 and txt.startswith("refused: ") and re.search(why, txt), txt


@pytest.mark.parametrize("tag", AUDITED)
def test_a_read_refuses_rm_objects_changed_since_setup(tmp_path, harness, tag):
    """Each READ runs the chase again under RM's locks: a descriptor RM swapped in after SETUP is refused."""
    w = World(tag)
    md2 = w.rs.memdesc(aspace=w.tables.addr("FBMEM"), size=w.size, ptes=[0], flags=w.tables.contiguous_mask)
    w.put(md2, "MEMORY_DESCRIPTOR", "pGpu", w.g["objgpu"])
    slot = w.physmem + rl.layout(w.isf, w.tables)["physmem.pMemDesc"]
    rc, txt = w.run(tmp_path, harness, (0, MIB), pokes=[(slot, md2)])
    assert rc == 1 and txt == "refused: RM's objects changed since SETUP (GPU, MemoryManager, descriptor or regions)\n"
    rc, txt = w.run(tmp_path, harness, (0, MIB), pokes=[(slot, w.md)])        # the same value: no change
    assert rc == 0, txt
    off, ty = w.isf.member("MemoryManager", "Ram.fbRegion")                   # region 0 marked reserved after SETUP
    rsvd = w.g["memory_manager"] + off + w.isf.member_offset("FB_REGION_DESCRIPTOR", "bRsvdRegion")
    word = int.from_bytes(w.kb.mem[w.kb.pa(rsvd):w.kb.pa(rsvd) + 8], "little")
    rc, txt = w.run(tmp_path, harness, (0, MIB), pokes=[(rsvd, word | 1)])
    assert rc == 1 and "RM's objects changed since SETUP" in txt, txt


@pytest.mark.parametrize("what", ["memmgr", "desc_base", "region_limit", "region_protected"])
def test_each_thing_setup_found_is_compared_before_a_read(tmp_path, harness, what):
    """G4 (R-b A-L4): each of these could change after SETUP, the chase still pass, and no case noticed. Each change
    here is one RM could make that the chase itself accepts; only the comparison with SETUP refuses it."""
    w = World("570.133.07", heap_base=0x200000)
    lay, nv, mm = rl.layout(w.isf, w.tables), w.isf, w.g["memory_manager"]
    off, ty = nv.member("MemoryManager", "Ram.fbRegion")
    reg = nv.type_size(ty["subtype"])
    if what == "memmgr":                        # another MemoryManager, byte for byte the same
        n = nv.sizeof("MemoryManager")
        copy = w.kb.alloc(n, 64)
        w.kb.write(copy, bytes(w.kb.mem[w.kb.pa(mm):w.kb.pa(mm) + n]))
        pokes = [(w.g["objgpu"] + lay["objgpu.pMemoryManager"], copy)]
    elif what == "desc_base":                   # the descriptor one page lower, still inside region 0
        pokes = [(w.md + lay["memdesc._pteArray"], 0x200000 - 0x1000)]
    elif what == "region_limit":                # region 0 one page shorter: still sorted, still spanning
        pokes = [(mm + off + nv.member_offset("FB_REGION_DESCRIPTOR", "limit"), FB - RSVD - 1 - 0x1000)]
    else:                                       # region 1 marked protected
        va = mm + off + reg + nv.member_offset("FB_REGION_DESCRIPTOR", "bProtected")
        pokes = [(va, int.from_bytes(w.kb.mem[w.kb.pa(va):w.kb.pa(va) + 8], "little") | 1)]
    rc, txt = w.run(tmp_path, harness, (0x200000, MIB), pokes=pokes)
    assert rc == 1 and txt == "refused: RM's objects changed since SETUP (GPU, MemoryManager, descriptor or regions)\n", txt


@pytest.mark.parametrize("phys, size, why", [
    (0, 0, "a read of 0(x0)? bytes"),
    (0, (16 << 20) + 0x1000, "a read of 0x1001000 bytes"),
    (0x100000, 0x1000, r"is not inside \[0x200000, "),                       # below the descriptor
    (FB - RSVD - 0x1000, 0x2000, r"is not inside \[0x200000, 0x2f0000000\)"),  # past the session's end
    (0xffffffffffff0000, 0x20000, "wraps"),
    (0x40000000, 0x1000, r"overlaps protected FB region 0"),
])
def test_a_read_is_refused_outside_the_descriptor_the_end_and_clear_of_protected_regions(tmp_path, harness, phys,
                                                                                          size, why):
    import re
    w = World("570.133.07", heap_base=0x200000, protected=0 if "protected" in why else None)
    rc, txt = w.run(tmp_path, harness, (phys, size))
    lines = txt.splitlines()
    assert rc == 1 and lines[0] == "ok" and re.search(why, lines[-1]) and "refused" in lines[-1], txt


@pytest.mark.parametrize("key, value, why", [
    ("memmgr.Ram.fbRegion.count", 33, "fbRegion holds 33 (the module has 32 slots)"),
    ("objgpumgr.gpuHandleIDList.count", 0, "gpuHandleIDList holds 0"),
    ("const.MEMDESC_FLAGS_PHYSICALLY_CONTIGUOUS", 0x300, "the contiguous flag 0x300 is not one bit"),
    ("transfer_surface.size", 0x48, "TRANSFER_SURFACE 0x48"),
    ("nvoc.classid_bits", 33, "classId bits 33 at 0 do not fit a u32"),
    ("nvoc.classid_shift", 0xffffffff, "classId bits 32 at 4294967295 do not fit a u32"),
    ("objsys.pGpuMgr", 1 << 20, "an object offset past 0x100000"),
    ("const.TRANSFER_FLAGS_PREFER_CE", 0, "TRANSFER_FLAGS_PREFER_CE 0 is not one bit"),
    ("const.TRANSFER_FLAGS_PREFER_CE", 0x41, "TRANSFER_FLAGS_PREFER_CE 0x41 is not one bit"),
    # G4 (R-b A-L4): the two bounds of the module's stack buffers no case turned red
    ("gpu_handle_id.pGpu", 12, "GPU_HANDLE_ID.pGpu 0xc past its size 0x10"),
    ("transfer_surface.pMemDesc", 0x1c, "TRANSFER_SURFACE 0x20 (pMemDesc +0x1c, offset +0x8"),
    ("transfer_surface.offset", 0x1c, "TRANSFER_SURFACE 0x20 (pMemDesc +0, offset +0x1c"),
])
def test_the_module_refuses_a_layout_outside_its_bounds(tmp_path, harness, key, value, why):
    w = World("570.133.07")
    v = rl.layout(w.isf, w.tables)
    v[key] = value
    rc, txt = w.run(tmp_path, harness, layout=_layout_file(tmp_path, "570.133.07", v))
    assert rc == 1 and txt.startswith("refused: layout: ") and why in txt, txt


# ---------------------------------------------------------------------------------------------- the builds
KERNELS = [k for k in ("6.8.0-106-generic", "6.8.0-107-generic") if Path(f"/lib/modules/{k}/build/Makefile").exists()]


@pytest.mark.parametrize("kernel", KERNELS or [pytest.param("none", marks=pytest.mark.skip(
    reason="no 6.8.0-106/107 kernel headers here (/lib/modules/<k>/build)"))])
def test_the_module_builds_against_the_box_kernels_without_a_warning(tmp_path, kernel):
    _cc()
    d = tmp_path / "km"
    d.mkdir()
    for f in ("nvf_rmread.c", "nvf_rmread_uapi.h", "nvf_rmread_chase.h", "nvf_rmread_ram.h", "nvf_rmread_kernel_ram.h", "Kbuild"):
        shutil.copy(SRC / f, d / f)
    r = subprocess.run(["make", "-C", f"/lib/modules/{kernel}/build", f"M={d}", "modules", "W=1",
                        "KCFLAGS=-Werror"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    ko = (d / "nvf_rmread.ko").read_bytes()
    assert f"vermagic={kernel.split('-generic')[0]}-generic SMP".encode() in ko
    assert b"license=GPL" in ko


NV_SRC = Path(os.environ.get("NVF_OGKM_DIR", str(ROOT / ".local" / "driver-sources")))


@pytest.mark.parametrize("tag", rl.AUDITED)
def test_the_tool_builds_with_each_audited_tags_own_headers(tmp_path, tag):
    src = NV_SRC / f"ogkm-{tag}"
    if not (src / "src/common/sdk/nvidia/inc/nvos.h").exists():
        pytest.skip(f"no open-gpu-kernel-modules tree for {tag} under {NV_SRC} (NVF_OGKM_DIR)")
    out = tmp_path / "nvf-rmread"
    r = subprocess.run(["make", "-s", "-C", str(SRC), f"NV_SRC={src}", f"TOOL={out}", "tool"], capture_output=True,
                       text=True)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    assert out.exists() and (out.stat().st_mode & 0o111)


# ---------------------------------------------------------------------------------------------- the tool's own checks
@pytest.fixture(scope="module")
def tool570(tmp_path_factory) -> Path:
    src = NV_SRC / "ogkm-570.133.07"
    if not (src / "src/common/sdk/nvidia/inc/nvos.h").exists():
        pytest.skip(f"no open-gpu-kernel-modules tree for 570.133.07 under {NV_SRC} (NVF_OGKM_DIR)")
    out = tmp_path_factory.mktemp("tool") / "nvf-rmread"
    subprocess.run(["make", "-s", "-C", str(SRC), f"NV_SRC={src}", f"TOOL={out}", "tool"], check=True,
                   capture_output=True)
    return out


S1_VERSION = ("NVRM version: NVIDIA UNIX Open Kernel Module for x86_64  570.133.07  Release Build  "
              "(dvs-builder@U22-I3-G01-1-1)  Fri Mar 14 12:57:14 UTC 2025\nGCC version:  gcc version 13.3.0\n")
NAMES = ["memmgrMemRead_IMPL", "serverutilGetResourceRef", "rmapiLockAcquire", "rmapiLockRelease", "rmapiLockIsOwner",
         "rmGpuLocksAcquire", "rmGpuLocksRelease", "rmGpuLockIsOwner", "g_pSys"] + [
    f"__nvoc_class_def_{c}" for c in rl.CLASSES]


def _proc(tmp: Path, version: str = S1_VERSION, lines: list[str] | None = None) -> Path:
    root = tmp / "proc"
    (root / "driver" / "nvidia").mkdir(parents=True)
    (root / "driver" / "nvidia" / "version").write_text(version)
    if lines is None:
        lines = [f"ffffffffc0{i:06x}00 {'b' if n == 'g_pSys' else 'r' if n.startswith('__nvoc') else 't'} {n}\t[nvidia]"
                 for i, n in enumerate(NAMES)]
        lines += ["ffffffffc1000000 t memmgrMemRead_IMPL\t[nvidia_uvm]", "ffffffff81000000 T _stext"]
    (root / "kallsyms").write_text("\n".join(lines) + "\n")
    return root


def _tool(tool: Path, proc: Path, *args) -> subprocess.CompletedProcess:
    return subprocess.run([str(tool), *map(str, args)], capture_output=True, text=True,
                          env={"NVF_RMREAD_TEST_PROC": str(proc), "PATH": "/usr/bin:/bin"})


def test_the_tool_checks_its_tag_the_layout_the_driver_and_the_symbols_before_any_device(tmp_path, tool570):
    lay = _layout_file(tmp_path, "570.133.07")
    r = _tool(tool570, _proc(tmp_path), "--layout", lay, "--info")
    assert r.returncode == 0 and "TEST: 15 symbols resolved; stopped before /dev/nvidiactl" in r.stdout, r.stderr
    assert "layout " in r.stdout and "tag 570.133.07" in r.stdout


@pytest.mark.parametrize("case, why", [
    ("other_layout", "the layout is for 580.178.04; this tool was built with 570.133.07's headers"),
    ("other_driver", "the loaded driver is not the layout's (open, x86_64, 570.133.07, Release)"),
    ("closed_driver", "the loaded driver is not the layout's"),
    ("missing", "rmGpuLockIsOwner is not in /proc/kallsyms as an [nvidia] symbol"),
    ("twice", "g_pSys is in more than one [nvidia] line of /proc/kallsyms"),
    ("hidden", "/proc/kallsyms shows memmgrMemRead_IMPL at 0: run as root (kptr_restrict)"),
    ("octal", "-s: 010 is not 0x<hex> or a decimal number"),
    ("negative", "-b: -1 is not 0x<hex> or a decimal number"),
    ("unaligned", "-s, -b and --chunk must be multiples of RM_PAGE_SIZE 0x1000"),
    ("bad_layout", "layout refused: "),
])
def test_the_tool_refuses_before_any_device(tmp_path, tool570, case, why):
    lay = _layout_file(tmp_path, "580.178.04" if case == "other_layout" else "570.133.07")
    version, lines = S1_VERSION, None
    if case == "other_driver":
        version = S1_VERSION.replace("570.133.07", "580.178.04")
    elif case == "closed_driver":
        version = S1_VERSION.replace("Open Kernel Module for x86_64", "x86_64 Kernel Module")
    elif case in ("missing", "twice", "hidden"):
        lines = [ln for ln in _proc(tmp_path / "base").joinpath("kallsyms").read_text().splitlines()
                 if not (case == "missing" and " rmGpuLockIsOwner\t" in ln)]
        if case == "twice":
            lines.append("ffffffffc0ffff00 b g_pSys\t[nvidia]")
        if case == "hidden":
            lines = [("0000000000000000" + ln[16:]) if " memmgrMemRead_IMPL\t[nvidia]" in ln else ln for ln in lines]
    args = ["--layout", lay, "-s", "0x0", "-b", "0x100000", "-o", tmp_path / "out.raw"]
    if case == "octal":
        args[3] = "010"
    elif case == "negative":
        args[5] = "-1"
    elif case == "unaligned":
        args[5] = "0x100800"
    elif case == "bad_layout":
        lay.write_text(lay.read_text().replace("memdesc.Size", "memdesc.Sizes"))
    r = _tool(tool570, _proc(tmp_path, version, lines), *args)
    assert r.returncode == 1 and why in r.stderr and "TEST: " not in r.stdout, (r.stdout, r.stderr)
    assert not (tmp_path / "out.raw").exists()


def test_the_tool_refuses_to_run_when_built_for_an_unaudited_tag(tmp_path):
    src = NV_SRC / "ogkm-575.64.05"
    if not (src / "src/common/sdk/nvidia/inc/nvos.h").exists():
        pytest.skip(f"no open-gpu-kernel-modules tree for 575.64.05 under {NV_SRC} (NVF_OGKM_DIR)")
    out = tmp_path / "nvf-rmread-575"
    subprocess.run(["make", "-s", "-C", str(SRC), f"NV_SRC={src}", f"TOOL={out}", "tool"], check=True,
                   capture_output=True)
    r = _tool(out, _proc(tmp_path), "--layout", _layout_file(tmp_path, "575.64.05"), "--info")
    assert r.returncode == 1 and "built for 575.64.05, whose RM calls were not audited" in r.stderr, r.stderr


def test_the_tool_and_the_writer_name_the_same_audited_tags():
    import re
    h = (SRC / "nvf_rmread_uapi.h").read_text()
    tags = re.search(r"#define NVF_RMREAD_AUDITED_TAGS\s+\{([^}]*)\}", h).group(1)
    assert tuple(re.findall(r'"([^"]+)"', tags)) == rl.AUDITED == AUDITED + ("595.71.05",)
