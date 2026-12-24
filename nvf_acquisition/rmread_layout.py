"""The layout nvf-rmread runs on: every RM offset, size and value its kernel module and its tool use, taken from one
profile's ISF and generated tables (Stage 4 PR 4-2b-2). The module compiles in none of them; the tool reads them from
this file and hands them to the module at SETUP.

    layout(isf, tables) -> dict[str, int]    the values, by key; LayoutRefused names what the profile cannot give
    render(values, meta) -> str              the layout file: a header, then one "key value" line per key, sorted
    write(profile_root, out) -> Path         both, for a profile directory (nvforensics.profile); never overwrites
    python -m nvf_acquisition.rmread_layout PROFILE -o FILE

What the reader does with them (tools/acquire/rmread/README.md):
  identity  an object's class by its own RTTI: obj + <C>.__nvoc_rtti -> NVOC_RTTI {pClassDef, offset 0} ->
            NVOC_CLASS_DEF.classInfo {size, classId}: pClassDef is __nvoc_class_def_<C> (kallsyms), classId is the
            table's; classInfo.size bounds every member read. A base part's RTTI names the base's class def and the
            part's offset in the object, which is how NVOC's own dynamic cast finds the object (__nvoc_dynamicCast)
  the GPU   g_pSys -> OBJSYS.pGpuMgr -> OBJGPUMGR.gpuHandleIDList[0, numGpuHandles).pGpu; and the allocation's own
            MEMORY_DESCRIPTOR.pGpu: the two routes must name the same OBJGPU
  the FB    hMemory -> RsResourceRef.pResource, a RsResource part whose RTTI offset is PhysicalMemory's ->
            that object, a PhysicalMemory by its own RTTI ->
            Memory.pMemDesc -> MEMORY_DESCRIPTOR {pGpu, Size == RM's memSize, _addressSpace == ADDR_FBMEM, _flags
            PHYSICALLY_CONTIGUOUS; its physical start _pteArray[0] + PteAdjust: heapBase, memdescDescribe)
  RM        OBJGPU's MemoryManager: pCeUtils (memmgrMemRead's copy engine; NULL means a CPU copy), and
            Ram.{fbTotalMemSizeMb, numFBRegions, fbRegion[]} (FB_REGION_DESCRIPTOR base, limit, bRsvdRegion,
            bProtected); memmgrMemRead's TRANSFER_SURFACE {pMemDesc, offset}; the lock and transfer values (the
            tables' rmread section) and ADDR_FBMEM (the tables' address_space)

These reads originated in the preparation repository's nvidia_core contract.
This acquisition repository checks the writer against the shared C reader in tests/test_rmread.py.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

from nvforensics.rm.routes import first, objgpu_child
from .profile_snapshot import snapshot

SCHEMA = "nvf-rmread-layout 2"
CLASSES = tuple("OBJSYS OBJGPUMGR OBJGPU MemoryManager CeUtils PhysicalMemory".split())   # the module's class slots
# the tables' rmread values: the module passes the first four into RM's calls; the tool allocates with the fifth
RMREAD = ("RMAPI_LOCK_FLAGS_WRITE", "GPUS_LOCK_FLAGS_NONE", "RM_LOCK_MODULES_MEM", "TRANSFER_FLAGS_PREFER_CE")
RMREAD_TOOL = ("RM_PAGE_SIZE_HUGE",)
MAX_TRANSFER_SURFACE = 64          # the module's buffer for memmgrMemRead's TRANSFER_SURFACE (uapi.h)
MAX_REGIONS = 32                   # the module's region slots (uapi.h NVF_RMREAD_MAX_REGIONS)
MAX_GPUS = 32                      # the module's GPU slots (uapi.h NVF_RMREAD_MAX_GPUS)
# The RM functions the module calls, with the signatures it calls them with, were read from source at these tags
# only (docs/AUDIT_2026-10-26_NVFBCE.md §5). An ISF records no call signature, so another tag waits for its own audit
# (acquisition across releases is further testing: DECISIONS 2026-10-26, C 18:18).
AUDITED = ("550.163.01", "570.133.07", "580.178.04", "595.71.05")


class LayoutRefused(ValueError):
    """The profile cannot give a value the reader needs: the message names it. No layout is written."""


def _width(isf, type_name: str, path: str, want: int, what: str) -> int:
    """The member's offset, refused unless its type is `want` bytes (the module reads it at that width)."""
    off, ty = isf.member(type_name, path)
    got = isf.type_size(ty)
    if got != want:
        raise LayoutRefused(f"{type_name}.{path} is {got} bytes, the reader reads {what} ({want} bytes)")
    return off


def _count(ty: dict, what: str) -> int:
    if ty.get("kind") != "array" or int(ty.get("count") or 0) <= 0:
        raise LayoutRefused(f"{what} is not a sized array in this ISF")
    return int(ty["count"])


def layout(isf, tables) -> dict[str, int]:
    """Every value nvf-rmread needs from this ISF and these tables (nvforensics.rm.tables.RmTables of the same tag)."""
    from nvforensics.isf import IsfError
    try:
        return _layout(isf, tables)
    except IsfError as e:
        raise LayoutRefused(f"the ISF has no {e.args[0][3:] if str(e.args[0]).startswith('no ') else e}") from None


def _layout(isf, tables) -> dict[str, int]:
    ptr = isf.pointer_size()
    if ptr != 8:
        raise LayoutRefused(f"pointers are {ptr} bytes in this ISF; the reader is for 64-bit RM")
    v: dict[str, int] = {}
    # NVOC identity: obj + __nvoc_rtti -> RTTI -> class def -> classInfo (from 575 the word at +0 is a union with the
    # metadata pointer, and the metadata begins with the RTTI: the same chase, member() finds the union's member)
    v["nvoc.rtti.OBJSYS"] = _width(isf, "OBJSYS", "__nvoc_rtti", ptr, "a pointer")
    v["nvoc.rtti.OBJGPUMGR"] = _width(isf, "OBJGPUMGR", "__nvoc_rtti", ptr, "a pointer")
    v["nvoc.rtti.OBJGPU"] = _width(isf, "OBJGPU", "__nvoc_rtti", ptr, "a pointer")
    v["nvoc.rtti.MemoryManager"] = _width(isf, "MemoryManager", "__nvoc_rtti", ptr, "a pointer")
    v["nvoc.rtti.CeUtils"] = _width(isf, "CeUtils", "__nvoc_rtti", ptr, "a pointer")
    # a PhysicalMemory is reached at its RsResource part (RsResourceRef.pResource): that part's RTTI (the base's
    # class def, the part's offset: __nvoc_initRtti; 575+ inside the metadata block) leads to the object, which is
    # then identified by its own
    v["nvoc.rtti.PhysicalMemory"] = _width(isf, "PhysicalMemory", "__nvoc_rtti", ptr, "a pointer")
    v["nvoc.rtti.RsResource"] = _width(isf, "RsResource", "__nvoc_rtti", ptr, "a pointer")
    v["nvoc.rtti_classdef"] = _width(isf, "NVOC_RTTI", "pClassDef", ptr, "a pointer")
    v["nvoc.rtti_offset"] = _width(isf, "NVOC_RTTI", "offset", 4, "a u32")
    v["nvoc.classdef_classinfo"] = isf.member_offset("NVOC_CLASS_DEF", "classInfo")
    v["nvoc.classinfo_size"] = _width(isf, "NVOC_CLASS_INFO", "size", 4, "a u32")
    v["nvoc.classinfo_classid"], cid = isf.member("NVOC_CLASS_INFO", "classId")   # 595+: in an anonymous struct
    if cid.get("kind") == "bitfield":                       # 595+: classId:24 beside visibility:2 in one u32
        v["nvoc.classid_shift"], v["nvoc.classid_bits"] = int(cid["bit_position"]), int(cid["bit_length"])
        if isf.type_size(cid["type"]) != 4:
            raise LayoutRefused("NVOC_CLASS_INFO.classId is a bitfield in a word that is not a u32")
    else:
        if isf.type_size(cid) != 4:
            raise LayoutRefused("NVOC_CLASS_INFO.classId is not a u32")
        v["nvoc.classid_shift"], v["nvoc.classid_bits"] = 0, 32
    ids = tables.need("nvoc_class_ids")
    for c in CLASSES:
        if c not in ids:
            raise LayoutRefused(f"the tables of {tables.tag} have no class id for {c}")
        v[f"classid.{c}"] = int(ids[c])
    # the GPU, from g_pSys
    v["objsys.pGpuMgr"] = _width(isf, "OBJSYS", "pGpuMgr", ptr, "a pointer")
    off, ty = isf.member("OBJGPUMGR", "gpuHandleIDList")
    v["objgpumgr.gpuHandleIDList"], v["objgpumgr.gpuHandleIDList.count"] = off, _count(ty, "OBJGPUMGR.gpuHandleIDList")
    v["objgpumgr.numGpuHandles"] = _width(isf, "OBJGPUMGR", "numGpuHandles", 4, "a u32")
    if v["objgpumgr.gpuHandleIDList.count"] > MAX_GPUS:
        raise LayoutRefused(f"gpuHandleIDList holds {v['objgpumgr.gpuHandleIDList.count']} GPUs; the module has "
                            f"{MAX_GPUS} slots")
    v["gpu_handle_id.size"] = isf.sizeof("GPU_HANDLE_ID")
    v["gpu_handle_id.pGpu"] = _width(isf, "GPU_HANDLE_ID", "pGpu", ptr, "a pointer")
    if isf.type_size(ty["subtype"]) != v["gpu_handle_id.size"]:
        raise LayoutRefused("OBJGPUMGR.gpuHandleIDList's elements are not GPU_HANDLE_IDs")
    # the GPU's MemoryManager and what memmgrMemRead uses of it
    off, ty = isf.member("OBJGPU", first(isf.has_member, "OBJGPU", objgpu_child("pMemoryManager")))   # by its route
    if isf.type_size(ty) != ptr:
        raise LayoutRefused("OBJGPU's pMemoryManager is not a pointer in this ISF")
    v["objgpu.pMemoryManager"] = off
    v["objgpu.gpuId"] = _width(isf, "OBJGPU", "gpuId", 4, "a u32")
    v["memmgr.pCeUtils"] = _width(isf, "MemoryManager", "pCeUtils", ptr, "a pointer")
    v["memmgr.Ram.fbTotalMemSizeMb"] = _width(isf, "MemoryManager", "Ram.fbTotalMemSizeMb", 8, "a u64")
    v["memmgr.Ram.numFBRegions"] = _width(isf, "MemoryManager", "Ram.numFBRegions", 4, "a u32")
    off, ty = isf.member("MemoryManager", "Ram.fbRegion")
    v["memmgr.Ram.fbRegion"], v["memmgr.Ram.fbRegion.count"] = off, _count(ty, "MemoryManager.Ram.fbRegion")
    v["fb_region.size"] = isf.sizeof("FB_REGION_DESCRIPTOR")
    v["fb_region.base"] = _width(isf, "FB_REGION_DESCRIPTOR", "base", 8, "a u64")
    v["fb_region.limit"] = _width(isf, "FB_REGION_DESCRIPTOR", "limit", 8, "a u64")
    v["fb_region.bRsvdRegion"] = _width(isf, "FB_REGION_DESCRIPTOR", "bRsvdRegion", 1, "a byte")
    v["fb_region.bProtected"] = _width(isf, "FB_REGION_DESCRIPTOR", "bProtected", 1, "a byte")
    if isf.type_size(ty["subtype"]) != v["fb_region.size"]:
        raise LayoutRefused("MemoryManager.Ram.fbRegion's elements are not FB_REGION_DESCRIPTORs")
    if v["memmgr.Ram.fbRegion.count"] > MAX_REGIONS:
        raise LayoutRefused(f"Ram.fbRegion holds {v['memmgr.Ram.fbRegion.count']} regions; the module has "
                            f"{MAX_REGIONS} slots")
    # the framebuffer descriptor of our own NV01_MEMORY_LOCAL_PHYSICAL (a PhysicalMemory: RsResourceRef.pResource
    # points at its RsResource part)
    v["resref.pResource"] = _width(isf, "RsResourceRef", "pResource", ptr, "a pointer")
    to_mem = isf.nvoc_base_offset("PhysicalMemory", "Memory")
    to_rs = isf.nvoc_base_offset("PhysicalMemory", "RsResource")
    if to_mem is None or to_rs is None:
        raise LayoutRefused("PhysicalMemory's NVOC bases (Memory, RsResource) are not in this ISF")
    v["physmem.RsResource"] = to_rs
    v["physmem.pMemDesc"] = to_mem + _width(isf, "Memory", "pMemDesc", ptr, "a pointer")
    v["memdesc.pGpu"] = _width(isf, "MEMORY_DESCRIPTOR", "pGpu", ptr, "a pointer")
    v["memdesc.Size"] = _width(isf, "MEMORY_DESCRIPTOR", "Size", 8, "a u64")
    v["memdesc._addressSpace"] = _width(isf, "MEMORY_DESCRIPTOR", "_addressSpace", 4, "a u32")
    v["memdesc._flags"] = _width(isf, "MEMORY_DESCRIPTOR", "_flags", 8, "a u64")
    v["memdesc.PteAdjust"] = _width(isf, "MEMORY_DESCRIPTOR", "PteAdjust", 4, "a u32")
    off, ty = isf.member("MEMORY_DESCRIPTOR", "_pteArray")
    if ty.get("kind") != "array" or isf.type_size(ty["subtype"]) != 8:
        raise LayoutRefused("MEMORY_DESCRIPTOR._pteArray is not an array of 8-byte addresses in this ISF")
    v["memdesc._pteArray"] = off
    # memmgrMemRead's source surface (the module zeroes it and sets these two)
    v["transfer_surface.size"] = isf.sizeof("TRANSFER_SURFACE")
    v["transfer_surface.pMemDesc"] = _width(isf, "TRANSFER_SURFACE", "pMemDesc", ptr, "a pointer")
    v["transfer_surface.offset"] = _width(isf, "TRANSFER_SURFACE", "offset", 8, "a u64")
    if v["transfer_surface.size"] > MAX_TRANSFER_SURFACE:
        raise LayoutRefused(f"TRANSFER_SURFACE is {v['transfer_surface.size']} bytes; the module's buffer is "
                            f"{MAX_TRANSFER_SURFACE}")
    # the values RM's calls take (gen_rm_tables.py from the tag's headers)
    try:
        v["const.ADDR_FBMEM"] = tables.addr("FBMEM")
        v["const.MEMDESC_FLAGS_PHYSICALLY_CONTIGUOUS"] = tables.contiguous_mask
    except (KeyError, ValueError) as e:
        raise LayoutRefused(str(e)) from None
    # the tool's allocation (not the module's): its PTE kind, PITCH, named before the chip is known, so it must be one
    # value in every chip family the tag ships; and RM's own handle range, which the tool's handles stay out of
    pitch = {fam: sorted(k for k, n in kinds.items() if n == "PITCH") for fam, kinds in tables.kinds_by_family.items()}
    vals = {tuple(x) for x in pitch.values()}
    if len(vals) != 1 or len(next(iter(vals))) != 1:
        raise LayoutRefused(f"the PITCH kind of tag {tables.tag} is not one value across its chip families ({pitch})")
    v["tool.PTE_KIND_PITCH"] = next(iter(vals))[0]
    ru = tables.need("rs_unique_handle")
    v["tool.RS_UNIQUE_HANDLE_BASE"], v["tool.RS_UNIQUE_HANDLE_RANGE"] = int(ru["base"]), int(ru["range"])
    v["tool.RM_PAGE_SIZE"] = int(tables.need("rm_page_size"))          # the tool's reads are page-aligned
    try:
        rr = (tables.need("rmread") or {}).get("values") or {}
    except ValueError as exc:
        raise LayoutRefused(f"{exc}; add acquisition constants with "
                            "python -m nvf_acquisition.prepare_profile") from None
    for name in RMREAD + RMREAD_TOOL:
        if name not in rr:
            raise LayoutRefused(f"the tables of {tables.tag} have no rmread.{name}"
                                + (": memmgrMemRead takes no CE preference before R545"
                                   if name == "TRANSFER_FLAGS_PREFER_CE" else ""))
        v[f"{'tool' if name in RMREAD_TOOL else 'const'}.{name}"] = int(rr[name])
    for k, x in v.items():                  # the module's fields are u32 (the mask u64): refused here, not truncated
        lim = 1 << 64 if k == "const.MEMDESC_FLAGS_PHYSICALLY_CONTIGUOUS" else 1 << 32
        if not 0 <= x < lim:
            raise LayoutRefused(f"{k} = {x:#x} does not fit the reader's field")
    return v


def render(values: dict[str, int], meta: dict[str, str]) -> str:
    """The file: the schema line, the provenance as `meta.<k> <text>` lines, then one `key 0x<hex>` line per value,
    each sorted (the tool's reader: tools/acquire/rmread/nvf_rmread_layoutfile.h)."""
    lines = [SCHEMA]
    lines += [f"meta.{k} {meta[k]}" for k in sorted(meta)]
    lines += [f"{k} {int(values[k]):#x}" for k in sorted(values)]
    return "\n".join(lines) + "\n"


def _sha256(p: Path) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def write(profile_root, out) -> Path:
    """The layout of a profile (its ISF and tables) at `out`, which must not exist."""
    from nvforensics.isf import Isf
    from nvforensics.profile import Profile
    from .tables import RmTables
    p = Profile.load(profile_root)
    if p.tag not in AUDITED:
        raise LayoutRefused(f"tag {p.tag}: the RM calls nvf-rmread makes are audited at {', '.join(AUDITED)} only "
                            "(tools/acquire/rmread/README.md); another tag needs that audit first")
    out = Path(out)
    if out.exists():
        raise LayoutRefused(f"{out} exists: a layout is written once")
    with snapshot(p) as files:
        values = layout(Isf.load(files["isf"]), RmTables(p.tag, path=files["rm_tables"]))
    meta = {"tag": p.tag, "profile": p.root.name, "profile_json_sha256": p.manifest_sha256,
            "isf_sha256": p.doc["files"]["isf"]["sha256"], "rm_tables_sha256": p.doc["files"]["rm_tables"]["sha256"],
            "nvrm_id": p.doc.get("nvrm_id") or "", "flavor": p.key["flavor"], "arch": p.key["arch"],
            "build": p.key["build"], "writer_sha256": _sha256(Path(__file__))}
    for k, s in meta.items():               # the tool reads "meta.<k> <text>": one line, never empty
        if not s or "\n" in s or s != s.strip():
            raise LayoutRefused(f"meta.{k} is {s!r}: the layout file needs it as one line of text")
    try:
        with out.open("x") as stream:
            stream.write(render(values, meta))
    except FileExistsError:
        raise LayoutRefused(f"{out} exists: a layout is written once") from None
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="write nvf-rmread's layout file from a profile")
    ap.add_argument("profile", help="a profile directory (tools/profile/build_profile.py)")
    ap.add_argument("-o", "--out", required=True)
    a = ap.parse_args(argv)
    try:
        path = write(a.profile, a.out)
    except (ValueError, OSError) as e:
        print(f"no layout — {e}", file=sys.stderr)
        return 1
    print(f"layout {path} ({path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
