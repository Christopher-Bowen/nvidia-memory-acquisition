"""Synthetic RM client lists with known answers, laid out with a real nvidia ISF over host/synth.X86Builder.

    rs = RmSynth(nv_isf, kb, RmTables(tag))                   # the ISF's tag: flag bits as memdescCreate reads them
    pres = rs.obj("VideoMemory", 0xed948f)                    # object with NVOC RTTIs; returns pResource
    rs.memory(pres, md=rs.memdesc(aspace=2, size=0x200000, ptes=[0x1a200000], flags=1 << 10), attr=0x11820004)
    root = rs.ref(0xc1d00001, 0x37a701, rs.obj("RmClientResource", 0x37a701))
    rs.link(root, left=rs.ref(0xcaf00001, 0xed948f, pres, parent=root))
    rs.client_list(base, [rs.client("Xorg", 1234, 0xc1d00001, root)])
    g = rs.gpu(tables, chip="GA106", bus=1, pci_ids=(0x10de, 0x2504, 0x1458, 0x4074), fb_size=12 << 30, heap=h)
    rs.gpu_lists([g], g_psys=<runtime address of g_pSys>, nv_linux_devices=<... of nv_linux_devices>)

Objects get the RTTI layout __nvoc_initRtti produces: the object's own RTTI at +0 and one RTTI per relative at that
relative's offset, each pointing at the relative's class def; the class def's NVOC_CASTINFO lists them all.
Relatives come from the ISF's __nvoc_base_* chain unless given (for classes the ISF does not have). From 575.64.05
(an ISF with NVOC_METADATA__<class>) each word points into the class's metadata block instead, as the generated
__nvoc_init_dataField / metadata initialisers lay it out: the block starts with the class's own RTTI and nests one
metadata block per base (metadata__<Base>), each starting with that relative's RTTI (g_video_mem_nvoc.c at 575).
Layouts that moved between tags are written where the ISF has them (nvforensics.rm.routes).
RmSynth(nv, kb, tables, full_nvoc=True) also writes what the object scan reads (Stage 3b): every object's
__nvoc_pbase_* ancestor pointers (__nvoc_init_<Class>), and RmClient objects with their RTTIs.
All fixtures include the reciprocal RsResource.pResourceRef and RsResourceRef.pClient.
nvoc_symbols() gives the class defs and RTTIs as the nvidia module's symbol table names them.
"""
from __future__ import annotations

import zlib

import numpy as np

from nvforensics.isf import Isf
from .host_synth import X86Builder
from nvforensics.rm.routes import CHIPHAL_VAR, HEAP_PMA, first, objgpu_child
from nvforensics.rm.tables import RmTables

MIB = 1 << 20


class RmSynth:
    def __init__(self, nv: Isf, kb: X86Builder, tables: RmTables, full_nvoc: bool = False):
        self.nv = nv
        self.kb = kb
        self.tables = tables
        self.full_nvoc = full_nvoc
        self._cdefs: dict[str, int] = {}
        self._rtti: dict[tuple[str, str], int] = {}
        self.class_ids: dict[str, int] = {}
        self._rels: dict[str, list[tuple[str, int]]] = {}
        self._children: dict[int, tuple[int, int]] = {}
        self._meta: dict[str, int] = {}                          # class -> its NVOC_METADATA__<class> block (575+)

    # ------------------------------------------------------------------ NVOC
    def _put(self, va: int, t: str, f: str, v: int) -> None:
        self.kb.put(self.nv, va, t, f, v)

    def relatives_of(self, name: str) -> list[tuple[str, int]]:
        out, seen = [(name, 0)], {name}
        for b, o in self.nv.nvoc_chain(name):
            if b not in seen:
                seen.add(b)
                out.append((b, o))
        return out

    def _route(self, type_name: str, routes: tuple[str, ...]) -> str:
        return first(self.nv.has_member, type_name, routes)

    def classdef(self, name: str, class_id: int | None = None, size: int | None = None,
                 relatives: list[tuple[str, int]] | None = None, visibility: int = 0) -> int:
        """NVOC_CLASS_DEF for `name` (created once); with castinfo listing its relatives' RTTIs. visibility: the bits
        595+ keeps beside classId in the same u32 (prelude.h:243-253; 0 in the generated class defs)."""
        if name in self._cdefs:
            return self._cdefs[name]
        if class_id is None:
            class_id = zlib.crc32(name.encode()) & 0xFFFFFF
        if size is None:
            size = self.nv.sizeof(name) if self.nv.has_type(name) else 0x200
        cdef = self.kb.alloc(self.nv.sizeof("NVOC_CLASS_DEF"), 16)
        self._cdefs[name] = cdef
        self.class_ids[name] = class_id
        info = cdef + self.nv.field_offset("NVOC_CLASS_DEF", "classInfo")
        self._put(info, "NVOC_CLASS_INFO", "size", size)
        self._put(info, "NVOC_CLASS_INFO", "classId", class_id)
        if visibility:
            self._put(info, "NVOC_CLASS_INFO", "visibility", visibility)
        self._put(info, "NVOC_CLASS_INFO", "name", self.kb.cstr(name))
        rels = relatives if relatives is not None else (self.relatives_of(name) if self.nv.has_type(name)
                                                       else [(name, 0)])
        cast = self.kb.alloc(self.nv.field_offset("NVOC_CASTINFO", "relatives") + 8 * len(rels), 16)
        self._put(cast, "NVOC_CASTINFO", "numRelatives", len(rels))
        o_rel = self.nv.field_offset("NVOC_CASTINFO", "relatives")
        for i, (rname, off) in enumerate(rels):
            self.kb.w64(cast + o_rel + 8 * i, self._rtti_for(name, rname, off))
        self._put(cdef, "NVOC_CLASS_DEF", "pCastInfo", cast)
        self._rels[name] = rels
        return cdef

    def _metadata_rtti(self, derived: str, rel: str) -> int | None:
        """575+: the RTTI of `rel` inside `derived`'s metadata block (the block's own rtti for derived, else the nested
        metadata__<rel>'s), or None when the ISF has no metadata type for `derived` (570 and before)."""
        mt = f"NVOC_METADATA__{derived}"
        if not self.nv.has_type(mt):
            return None
        if derived not in self._meta:
            self._meta[derived] = self.kb.alloc(self.nv.sizeof(mt), 16)

        def find(t: str, off: int) -> int | None:
            if t == f"NVOC_METADATA__{rel}":
                return off + self.nv.field_offset(t, "rtti")
            for fname, f in self.nv.fields(t).items():
                if fname.startswith("metadata__"):
                    hit = find(f["type"]["name"], off + int(f["offset"]))
                    if hit is not None:
                        return hit
            return None
        at = find(mt, 0)
        if at is None:
            raise ValueError(f"{mt} nests no metadata__{rel}")
        return self._meta[derived] + at

    def _rtti_for(self, derived: str, rel: str, off: int) -> int:
        key = (derived, rel)
        if key not in self._rtti:
            r = self._metadata_rtti(derived, rel)
            if r is None:
                r = self.kb.alloc(self.nv.sizeof("NVOC_RTTI"), 8)
            self._rtti[key] = r
            target = self._cdefs[derived] if rel == derived else self.classdef(rel)
            self._put(r, "NVOC_RTTI", "pClassDef", target)
            self._put(r, "NVOC_RTTI", "offset", off)
        return self._rtti[key]

    def obj(self, name: str, class_id: int, size: int | None = None,
            relatives: list[tuple[str, int]] | None = None) -> int:
        """Allocate an object of class `name` with its RTTIs in place; returns pResource (its RsResource base)."""
        self.classdef(name, class_id, size, relatives)
        rels = self._rels[name]
        sz = size or (self.nv.sizeof(name) if self.nv.has_type(name) else 0x200)
        o = self.kb.alloc(sz, 64)
        self.stamp(name, o)
        rs = dict(rels).get("RsResource")
        if rs is None:
            raise ValueError(f"{name} has no RsResource relative")
        return o + rs

    def nvoc_object(self, name: str, class_id: int | None = None, size: int | None = None) -> int:
        """An NVOC object that is not a resource (e.g. Heap): its own RTTI at +0 and each relative's at its offset.
        Returns the object's address."""
        self.classdef(name, class_id, size)
        sz = size or (self.nv.sizeof(name) if self.nv.has_type(name) else 0x200)
        o = self.kb.alloc(sz, 64)
        self.stamp(name, o)
        return o

    def stamp(self, name: str, o: int) -> None:
        """What objCreate writes before the constructor: every relative's RTTI at its offset (__nvoc_initRtti; from 575
        a pointer into the metadata block) and, with full_nvoc, the class's own __nvoc_pbase_* members
        (__nvoc_init_<Class>: each names the object's part of that ancestor)."""
        for rname, off in self._rels[name]:
            self.kb.w64(o + off, self._rtti_for(name, rname, off))
        if self.full_nvoc and self.nv.has_type(name):
            rels = dict(self._rels[name])
            for f, spec in self.nv.fields(name).items():
                if f.startswith("__nvoc_pbase_") and f[len("__nvoc_pbase_"):] in rels:
                    self.kb.w64(o + int(spec["offset"]), o + rels[f[len("__nvoc_pbase_"):]])

    def nvoc_symbols(self) -> list[tuple[str, int, str]]:
        """(name, address, kallsyms letter) of every class def and stand-alone RTTI made so far, as the nvidia module's
        symbol table names them (575+ keeps its RTTIs inside the metadata blocks: no __nvoc_rtti_* symbol)."""
        out = [(f"__nvoc_class_def_{n}", a, "R") for n, a in self._cdefs.items()]
        out += [(f"__nvoc_rtti_{d}_{r}", a, "r") for (d, r), a in self._rtti.items() if d not in self._meta]
        return sorted(out)

    def pma_heap(self, regions: list[tuple[int, np.ndarray]], granularity: int = 0x10000,
                 stats_free_frames: int | None = None, nbits: int = 7, alloc_bits: tuple = (0, 1)) -> int:
        """A Heap whose PMA holds `regions`: (base, state per frame as uint8, bit k = map[k]). Bitmaps are laid out as
        pmaRegmapInit leaves them, including the pinned bits past the last frame. alloc_bits: the (MAP_IDX_ALLOC_UNPIN,
        MAP_IDX_ALLOC_PIN) the image is written with (every matrix tag's are 0 and 1; a permuted profile's differ). The PMA is embedded (Heap.pmaObject)
        up to 575 and allocated apart behind Heap.pPmaObject from 580, as the ISF has it. Returns the Heap."""
        nv, kb = self.nv, self.kb
        heap = self.nvoc_object("Heap")
        if self._route("Heap", HEAP_PMA) == "pmaObject":
            pma = heap + nv.field_offset("Heap", "pmaObject")
        else:
            pma = kb.alloc(nv.sizeof("PMA"), 64)
            self._put(heap, "Heap", "pPmaObject", pma)
        self._put(pma, "PMA", "regSize", len(regions))
        free = 0
        for i, (base, state) in enumerate(regions):
            state = np.asarray(state, dtype=np.uint8)
            frames = len(state)
            length = ((frames - 1) >> 6) + 1
            d = kb.alloc(nv.sizeof("PMA_REGION_DESCRIPTOR"), 8)
            self._put(d, "PMA_REGION_DESCRIPTOR", "base", base)
            self._put(d, "PMA_REGION_DESCRIPTOR", "limit", base + frames * granularity - 1)
            m = kb.alloc(nv.sizeof("PMA_REGMAP"), 8)
            self._put(m, "PMA_REGMAP", "totalFrames", frames)
            self._put(m, "PMA_REGMAP", "mapLength", length)
            for k in range(nbits):
                bits = np.zeros(length * 64, dtype=np.uint8)
                bits[:frames] = (state >> k) & 1
                if k == alloc_bits[1]:
                    bits[frames:] = 1                     # pmaRegmapInit: trailing bits of the last word pinned
                bm = kb.alloc(length * 8, 8)
                kb.write(bm, np.packbits(bits, bitorder="little").tobytes())
                kb.w64(m + nv.field_offset("PMA_REGMAP", "map") + 8 * k, bm)
            kb.w64(pma + nv.field_offset("PMA", "pRegDescriptors") + 8 * i, d)
            kb.w64(pma + nv.field_offset("PMA", "pRegions") + 8 * i, m)
            free += int(np.count_nonzero((state & sum(1 << b for b in alloc_bits)) == 0))
        kb.w64(pma + nv.field_offset("PMA", "pmaStats") + nv.field_offset("PMA_STATS", "numFreeFrames"),
               free if stats_free_frames is None else stats_free_frames)
        return heap

    def base_of(self, p_resource: int, name: str, base: str) -> int:
        rels = dict(self._rels[name])
        return p_resource - rels["RsResource"] + rels[base]

    # ------------------------------------------------------------------ Memory objects
    def memdesc(self, aspace: int, size: int, ptes: list[int], flags: int = 0, adjust: int = 0, kind: int = 0x100,
                gran: int = 0x1000, iova: list[int] | None = None, heap: int = 0, dup: int = 1,
                page_count: int | None = None, array_size: int | None = None) -> int:
        """A MEMORY_DESCRIPTOR as memdescCreate leaves it: DupCount 1 (the allocating Memory object; pass dup=n for a
        descriptor n Memory objects share, memCopyConstruct adds one per dup), pageArrayGranularity RM_PAGE_SIZE
        (mem_desc.c:385; gran=0 plants a freed or garbage one), PageCount the 4 KiB pages of size + adjust
        (mem_desc.c:2357; page_count= overrides it), pageArraySize 1 when the tag's PHYSICALLY_CONTIGUOUS flag is set
        and the 4 KiB pages + 1 otherwise (mem_desc.c:320-327; array_size= overrides it)."""
        n = self.nv.field_offset("MEMORY_DESCRIPTOR", "_pteArray") + 8 * max(1, len(ptes) + 1)
        md = self.kb.alloc(max(n, self.nv.sizeof("MEMORY_DESCRIPTOR")), 64)
        p = lambda f, v: self._put(md, "MEMORY_DESCRIPTOR", f, v)   # noqa: E731
        p("_addressSpace", aspace)
        p("Size", size)
        p("_flags", flags)
        p("PteAdjust", adjust)
        p("_pteKind", kind)
        p("pageArrayGranularity", gran)
        pages = (size + adjust + 0xFFF) >> 12
        if self.nv.has_field("MEMORY_DESCRIPTOR", "PageCount"):
            p("PageCount", pages if page_count is None else page_count)
        if self.nv.has_field("MEMORY_DESCRIPTOR", "pageArraySize"):         # 570.133.07 on (before: not kept)
            if array_size is None:
                array_size = 1 if flags & self.tables.contiguous_mask else pages + 1
            p("pageArraySize", array_size)
        if heap:
            p("pHeap", heap)
        if self.nv.has_field("MEMORY_DESCRIPTOR", "DupCount"):
            p("DupCount", dup & 0xFFFFFFFF)
        o = self.nv.field_offset("MEMORY_DESCRIPTOR", "_pteArray")
        for i, a in enumerate(ptes):
            self.kb.w64(md + o + 8 * i, a)
        if iova is not None:
            im = self.kb.alloc(self.nv.field_offset("IOVAMAPPING", "iovaArray") + 8 * (len(iova) + 1), 16)
            oi = self.nv.field_offset("IOVAMAPPING", "iovaArray")
            for i, a in enumerate(iova):
                self.kb.w64(im + oi + 8 * i, a)
            self._put(im, "IOVAMAPPING", "pPhysMemDesc", md)
            p("_pIommuMappings", im)
        return md

    def memory(self, p_resource: int, name: str, md: int, attr: int = 0, attr2: int = 0, type_: int = 0,
               pitch: int = 0, linked: bool = True) -> int:
        """A Memory object as memConstructCommon leaves it: isMemDescOwner TRUE and dupListItem a ring of itself
        (linked=False: the early return before the ring is set, both links 0). Returns the Memory base VA."""
        mem = self.base_of(p_resource, name, "Memory")
        self._put(mem, "Memory", "pMemDesc", md)
        self._put(mem, "Memory", "Attr", attr)
        self._put(mem, "Memory", "Attr2", attr2)
        self._put(mem, "Memory", "Type", type_)
        self._put(mem, "Memory", "Pitch", pitch)
        if self.nv.has_field("Memory", "isMemDescOwner"):
            self.kb.write(mem + self.nv.field_offset("Memory", "isMemDescOwner"), b"\x01")
        if self.nv.has_field("Memory", "dupListItem") and linked:
            self._ring_set(mem, mem, mem)
        return mem

    def _ring_set(self, mem: int, nxt: int | None = None, prv: int | None = None) -> None:
        dl = self.nv.field_offset("Memory", "dupListItem")
        if nxt is not None:
            self.kb.w64(mem + dl + self.nv.field_offset("memCircularListItem", "pNext"), nxt)
        if prv is not None:
            self.kb.w64(mem + dl + self.nv.field_offset("memCircularListItem", "pPrev"), prv)

    def _ring(self, mem: int) -> tuple[int, int]:
        dl = self.nv.field_offset("Memory", "dupListItem")
        rd = lambda o: int.from_bytes(self.kb.mem[self.kb.pa(mem + dl + o):self.kb.pa(mem + dl + o) + 8], "little")  # noqa: E731
        return (rd(self.nv.field_offset("memCircularListItem", "pNext")),
                rd(self.nv.field_offset("memCircularListItem", "pPrev")))

    def dup(self, src_mem: int, dst_mem: int) -> None:
        """memCopyConstruct: the dup is not the owner and goes into the source's ring right after it (the caller
        gives both objects the same memdesc and its DupCount)."""
        self.kb.write(dst_mem + self.nv.field_offset("Memory", "isMemDescOwner"), b"\x00")
        nxt, _prv = self._ring(src_mem)
        self._ring_set(dst_mem, nxt, src_mem)
        self._ring_set(src_mem, dst_mem, None)
        self._ring_set(nxt, None, dst_mem)

    # ------------------------------------------------------------------ resource maps and clients
    def ref(self, h: int, class_id: int, p_resource: int, parent: int = 0, key: int | None = None,
            *, backlink: bool = True) -> int:
        """MapNode + RsResourceRef. `parent` is the parent ref node. Use backlink=False for an unmapped resource."""
        nsz = self.nv.sizeof("MapNode")
        node = self.kb.alloc(nsz + self.nv.sizeof("RsResourceRef"), 32)
        ref = node + nsz
        self._put(node, "MapNode", "key", h if key is None else key)
        self._put(ref, "RsResourceRef", "hResource", h)
        self._put(ref, "RsResourceRef", "internalClassId", class_id)
        self._put(ref, "RsResourceRef", "pResource", p_resource)
        self._put(ref, "RsResourceRef", "pParentRef", parent + nsz if parent else 0)
        if p_resource and backlink:              # resource->pResourceRef (rs_server.c)
            self._put(p_resource, "RsResource", "pResourceRef", ref)
        return node

    def link(self, node: int, left: int = 0, right: int = 0, *, set_parent: bool = True) -> None:
        self._children[node] = (left, right)
        self._put(node, "MapNode", "pLeft", left)
        self._put(node, "MapNode", "pRight", right)
        for c in (left, right):
            if c and set_parent:
                self._put(c, "MapNode", "pParent", node)

    def client(self, name: str, pid: int, h_client: int, root: int, *, map_count: int | None = None) -> int:
        """An RmClient whose resource map's root is `root`: pRoot, nodeOffset and count where mapInit_IMPL and
        mapInsert put them, by member path through the ISF (R11 rest); map_count= plants another count."""
        rm = self.kb.alloc(self.nv.sizeof("RmClient"), 64)
        if self.full_nvoc:
            self.classdef("RmClient")
            self.stamp("RmClient", rm)
        o_name = self.nv.field_offset("RmClient", "name")
        n_name = int(self.nv.field_type("RmClient", "name")["count"])
        self.kb.write(rm + o_name, name.encode()[:n_name - 1] + b"\0")
        self._put(rm, "RmClient", "ProcID", pid)
        rs = rm + self.nv.field_offset("RmClient", "__nvoc_base_RsClient")
        self._put(rs, "RsClient", "hClient", h_client)
        self.attach_map(rm, root, map_count=map_count)
        return rm

    def attach_map(self, rm: int, root: int, *, map_count: int | None = None) -> None:
        """Populate reciprocal links and refresh the map header after attaching resources."""
        rs = rm + self.nv.field_offset("RmClient", "__nvoc_base_RsClient")
        rmap = rs + self.nv.field_offset("RsClient", "resourceMap")
        base = rmap + self.nv.member_offset("RsRefMap", "real.base")                # the MapBase
        self._putp(rmap, "RsRefMap", "real.base.pRoot", root)
        self._putp(rmap, "RsRefMap", "real.base.nodeOffset", -self.nv.sizeof("MapNode"))   # mapInit_IMPL
        stack, seen = [root], set()
        while stack:                                                # every node of the tree: pMap -> this map
            n = stack.pop()
            if not n or n in seen:
                continue
            seen.add(n)
            if self.nv.has_field("MapNode", "pMap"):
                self._put(n, "MapNode", "pMap", base)
            self._put(n + self.nv.sizeof("MapNode"), "RsResourceRef", "pClient", rs)
            stack.extend(self._children.get(n, ()))
        self._putp(rmap, "RsRefMap", "real.base.count", len(seen) if map_count is None else map_count)

    def client_list(self, base: int, rms: list[int], *, count: int | None = None,
                    node_offset: int | None = None) -> list[int]:
        """g_clientListBehindGpusLock as listInit_IMPL / listAppend leave it: ListNode {pPrev, pNext, pList} followed by
        the RmClient* payload; RmClientList.real.base.pHead / pTail / count / nodeOffset (-sizeof(ListNode), list.c:44)
        by member path through the ISF (R11 rest). count= and node_offset= plant other values."""
        nsz = self.nv.sizeof("ListNode")
        psz = self.nv.pointer_size()
        lb = base + self.nv.member_offset("RmClientList", "real.base")           # the ListBase pList points at
        nodes = [self.kb.alloc(nsz + psz, 16) for _ in rms]
        for i, (n, rm) in enumerate(zip(nodes, rms)):
            self._put(n, "ListNode", "pPrev", nodes[i - 1] if i else 0)
            self._put(n, "ListNode", "pNext", nodes[i + 1] if i + 1 < len(nodes) else 0)
            if self.nv.has_member("ListNode", "pList"):                # PORT_IS_CHECKED_BUILD (0 from 575)
                self._put(n, "ListNode", "pList", lb)
            self.kb.write(n + nsz, rm.to_bytes(psz, "little"))
        self._putp(base, "RmClientList", "real.base.pHead", nodes[0] if nodes else 0)
        self._putp(base, "RmClientList", "real.base.pTail", nodes[-1] if nodes else 0)
        self._putp(base, "RmClientList", "real.base.count", len(nodes) if count is None else count)
        self._putp(base, "RmClientList", "real.base.nodeOffset", -nsz if node_offset is None else node_offset)
        return nodes

    # ------------------------------------------------------------------ GPU identity (H2)
    def _putp(self, va: int, t: str, path: str, v: int) -> None:
        off, ty = self.nv.member(t, path)
        n = self.nv.type_size(ty)
        self.kb.write(va + off, (v & ((1 << (8 * n)) - 1)).to_bytes(n, "little"))

    @staticmethod
    def _place(fields: dict, **values: int) -> int:
        """Inverse of RmTables' field decode: each value at its generated [hi, lo] position."""
        out = 0
        for k, v in values.items():
            hi, lo = fields[k.upper()]
            out |= (v & ((1 << (hi - lo + 1)) - 1)) << lo
        return out

    def gpu(self, tables, *, chip: str, pci_ids: tuple[int, int, int, int], fb_size: int, domain: int = 0,
            bus: int = 1, device: int = 0, gpu_id: int | None = None, regions: list[tuple] | None = None,
            heap: int | None = None, name: str | None = None, short_name: str | None = None, bar1: int = 256 * MIB,
            big_page: int = 0x10000, gmmu_chip: str | None = None, revision: tuple[int, int] = (0xA, 1),
            iovaspace_id: int | None = None, heap_start: int = 0, wpr_meta: dict | None = None,
            wpr_pointer: int | None = None) -> dict:
        """One GPU as RM and the Linux glue hold it: OBJGPU (PMC_BOOT_42, halImpl, ChipHal index, busInfo, gpuId,
        idInfo, fbLength), its MemoryManager (FB size, region table, the Heap), KernelGsp (fb_length, name strings),
        KernelGmmu (the generated formats of `gmmu_chip`, default `chip`, for 64 and 128 KiB big pages), and its
        nv_linux_state_t / nv_priv_t. Values are the caller's; layouts and encodings come from the ISF and `tables`.
        regions: (base, limit, reserved) or (base, limit, reserved, bInternalHeap) each (the flag 0 when absent).
        heap_start: MemoryManager.heapStartOffset; the Heap then spans [heap_start, FB end) (base heap_start, total the
        rest: mem_mgr.c:973-996).
        wpr_meta: write the GspFwWprMeta page KernelGsp.pWprMeta points at (Stage 4 PR 4-1a): the tag's magic and
        revision (tables.gsp_wpr_meta) and a layout in the top region (wpr_layout()), each field the dict names
        overriding it. wpr_pointer: store this value in KernelGsp.pWprMeta instead, with no page (an unmapped address
        for a page that does not read). Neither: the pointer stays 0, as before 4-1a.
        Returns the addresses and the values written (gpu_lists() links them into RM's lists)."""
        from nvforensics.gmmu.fmt import Format
        nv, kb, P = self.nv, self.kb, self._putp
        arch_impl = next(((c["arch"], c["impl"]) for c in tables.chip_hal if c["name"] == chip), None)
        if arch_impl is None:
            raise ValueError(f"{chip} is not in RM's chip table at {tables.tag}")
        hal = nv.enum(nv.find_enum_with("HAL_IMPL_MAXIMUM")).get(f"HAL_IMPL_{chip}")
        var = next(c["hal_var_idx"] for c in tables.chip_hal if c["name"] == chip)
        boot42 = self._place(tables.pmc_boot_42, architecture=arch_impl[0], implementation=arch_impl[1],
                             major_revision=revision[0], minor_revision=revision[1])
        dbdf = self._place(tables.busdevice, domain=domain, bus=bus, device=device)
        gid = gpu_id if gpu_id is not None else ((domain & 0xFFFF) << 16) | (bus << 8) | device   # gpu.c:245
        vendor, dev, sv, sd = pci_ids
        g = kb.alloc(nv.sizeof("OBJGPU"), 64)
        for path, v in (("chipId1", boot42), ("halImpl", hal),
                        (self._route("OBJGPU", CHIPHAL_VAR), var), ("gpuId", gid),
                        ("busInfo.nvDomainBusDeviceFunc", dbdf),
                        ("busInfo.iovaspaceId", gid if iovaspace_id is None else iovaspace_id),
                        ("idInfo.PCIDeviceID", self._place(tables.pci_config, vendor_id=vendor, device_id=dev)),
                        ("idInfo.PCISubDeviceID", self._place(tables.pci_config, subsystem_vendor_id=sv,
                                                              subsystem_id=sd)),
                        ("idInfo.PCIRevisionID", revision[0] << 4 | revision[1]), ("fbLength", bar1),
                        ("isGspClient", 1)):
            P(g, "OBJGPU", path, v)
        # MemoryManager and the Heap
        mm = kb.alloc(nv.sizeof("MemoryManager"), 64)
        rsvd = 64 * MIB
        regions = regions or [(0, fb_size - rsvd - 1, False), (fb_size - rsvd, fb_size - 1, True)]
        for path, v in (("Ram.fbAddrSpaceSizeMb", (regions[-1][1] + MIB - 1) // MIB), ("Ram.fbTotalMemSizeMb",
                        fb_size // MIB), ("Ram.numFBRegions", len(regions)), ("heapStartOffset", heap_start)):
            P(mm, "MemoryManager", path, v)
        off, ty = nv.member("MemoryManager", "Ram.fbRegion")
        esz = nv.type_size(ty["subtype"])
        for i, (b, lim, r, *heap_flag) in enumerate(regions):    # (base, limit, reserved[, bInternalHeap])
            for f, v in (("base", b), ("limit", lim), ("bRsvdRegion", int(r)), ("rsvdSize", (lim - b + 1) if r else 0),
                         ("bInternalHeap", int(bool(heap_flag and heap_flag[0])))):
                P(mm + off + i * esz, "FB_REGION_DESCRIPTOR", f, v)
        heap = heap or self.nvoc_object("Heap")
        P(heap, "Heap", "base", heap_start)
        P(heap, "Heap", "total", (regions[-1][1] + MIB) // MIB * MIB - heap_start)
        P(mm, "MemoryManager", "pHeap", heap)
        # KernelGsp static info
        kg = kb.alloc(nv.sizeof("KernelGsp"), 64)
        P(kg, "KernelGsp", "gspStaticInfo.fb_length", fb_size)
        for path, text in (("gspStaticInfo.gpuNameString", name), ("gspStaticInfo.gpuShortNameString", short_name)):
            if text:
                kb.write(kg + nv.member_offset("KernelGsp", path), text.encode() + b"\0")
        wpr_values = None
        if wpr_pointer is not None:
            P(kg, "KernelGsp", "pWprMeta", wpr_pointer)
        elif wpr_meta is not None:
            wpr_values = self.wpr_meta_page(tables, kg, regions, **wpr_meta)
        # KernelGmmu: pFmtFamilies[version - 1].pFmts[0 (64 KiB), 1 (128 KiB)] (kern_gmmu.c:614-645)
        gm = kb.alloc(nv.sizeof("KernelGmmu"), 64)
        P(gm, "KernelGmmu", "defaultBigPageSize", big_page)
        fam = kb.alloc(nv.sizeof("GMMU_FMT_FAMILY"), 64)
        version = None
        for b, bps in enumerate((16, 17)):
            fmt = Format.for_chip(gmmu_chip or chip, bps, tables.tag)
            version = fmt.version
            f = kb.alloc(nv.sizeof("GMMU_FMT"), 64)
            P(f, "GMMU_FMT", "version", fmt.version)
            P(f, "GMMU_FMT", "pRoot", self._levels(fmt))
            kb.w64(fam + nv.member_offset("GMMU_FMT_FAMILY", "pFmts") + 8 * b, f)
        kb.w64(gm + nv.member_offset("KernelGmmu", "pFmtFamilies") + 8 * (version - 1), fam)
        for n, a in (("pMemoryManager", mm), ("pKernelGsp", kg), ("pKernelGmmu", gm)):
            P(g, "OBJGPU", self._route("OBJGPU", objgpu_child(n)), a)
        # the Linux glue: nv_linux_state_t (nv_state embedded) and its nv_priv_t; not in a profile of nv-kernel.o
        # alone (the matrix ISFs), which then gets none (nvl and priv None)
        nvl = priv = None
        if nv.has_type("nv_linux_state_t"):
            nvl = kb.alloc(nv.sizeof("nv_linux_state_t"), 64)
            priv = kb.alloc(nv.sizeof("nv_priv_t"), 64)
            ns = nvl + nv.member_offset("nv_linux_state_t", "nv_state")
            P(priv, "nv_priv_t", "pGpu", g)
            for path, v in (("priv", priv), ("pci_info.domain", domain), ("pci_info.bus", bus),
                            ("pci_info.slot", device), ("pci_info.vendor_id", vendor), ("pci_info.device_id", dev),
                            ("subsystem_vendor", sv), ("subsystem_id", sd), ("gpu_id", gid),
                            ("iovaspace_id", gid if iovaspace_id is None else iovaspace_id)):
                P(ns, "nv_state_t", path, v)
        return {"objgpu": g, "memory_manager": mm, "heap": heap, "kernel_gsp": kg, "kernel_gmmu": gm, "nvl": nvl,
                "priv": priv, "gpu_id": gid, "dbdf": dbdf, "chip_id1": boot42, "hal_impl": hal,
                "regions": regions, "wpr_meta": wpr_values}

    def wpr_meta_page(self, tables, kernel_gsp: int, regions: list[tuple[int, int, bool]], **fields: int) -> dict:
        """A GspFwWprMeta page (4 KiB, contiguous: kgspAllocBootArgs_TU102) with KernelGsp.pWprMeta pointing at it:
        the tag's magic and revision (tables.gsp_wpr_meta), wpr_layout(regions), each named field overriding. Returns
        the values written."""
        page = self.kb.alloc(0x1000, 0x1000)
        w = tables.need("gsp_wpr_meta")
        vals = {"magic": w["GSP_FW_WPR_META_MAGIC"], "revision": w["GSP_FW_WPR_META_REVISION"],
                **self.wpr_layout(regions), **fields}
        for f, v in vals.items():
            self._putp(page, "GspFwWprMeta", f, v)
        self._putp(kernel_gsp, "KernelGsp", "pWprMeta", page)
        return vals

    @staticmethod
    def wpr_layout(regions: list[tuple[int, int, bool]]) -> dict:
        """A GSP WPR layout inside the top region, in the order gsp_fw_wpr_meta.h draws it from the top down: the VGA
        workspace (the top 1 MiB), FRTS (1 MiB) at the top of WPR2, WPR2 from 1 MiB above the region's base, the
        non-WPR heap from its base (gspFwRsvdStart = nonWprHeapOffset). Sizes are invented; the order is RM's."""
        end = regions[-1][1] + 1
        base = regions[-1][0]
        vga = end - MIB
        return {"fbSize": end, "vgaWorkspaceOffset": vga, "gspFwWprEnd": vga, "frtsOffset": vga - MIB,
                "gspFwWprStart": base + MIB, "nonWprHeapOffset": base, "gspFwRsvdStart": base}

    def _levels(self, fmt) -> int:
        """fmt's MMU_FMT_LEVELs as one array, each subLevels pointing at its consecutive sub-levels (mmu_fmt.h)."""
        nv, kb, P = self.nv, self.kb, self._putp
        lsz = nv.sizeof("MMU_FMT_LEVEL")
        arr = kb.alloc(lsz * len(fmt.levels), 64)
        for i, lv in enumerate(fmt.levels):
            a = arr + i * lsz
            subs = list(lv.sub_levels)
            if subs and subs != list(range(subs[0], subs[0] + len(subs))):
                raise ValueError(f"{fmt.name}: level {i}'s sub-levels {subs} are not consecutive")
            for f, v in (("virtAddrBitLo", lv.va_lo), ("virtAddrBitHi", lv.va_hi), ("entrySize", lv.entry_size),
                         ("bPageTable", int(lv.page_table)), ("numSubLevels", len(subs)),
                         ("subLevels", arr + subs[0] * lsz if subs else 0)):
                P(a, "MMU_FMT_LEVEL", f, v)
        return arr

    def gpu_lists(self, tables, gpus: list[dict], *, g_psys: int | None, nv_linux_devices: int | None,
                  probed_extra: list[tuple[int, int]] = ()) -> dict:
        """RM's GPU lists over gpu() results: OBJSYS -> OBJGPUMGR (gpuHandleIDList, numGpuHandles, probedGpus with every
        other slot NV0000_CTRL_GPU_INVALID_ID; probed_extra: (gpuId, gpuDomainBusDevice) slots with no OBJGPU),
        the nv_linux_devices list in `gpus` order, and the two globals at the given runtime addresses (None: the
        global is left unwritten)."""
        nv, kb, P = self.nv, self.kb, self._putp
        sysobj = kb.alloc(nv.sizeof("OBJSYS"), 64)
        mgr = kb.alloc(nv.sizeof("OBJGPUMGR"), 64)
        P(sysobj, "OBJSYS", "pGpuMgr", mgr)
        hoff, hty = nv.member("OBJGPUMGR", "gpuHandleIDList")
        hsz = nv.type_size(hty["subtype"])
        for i, g in enumerate(gpus):
            P(mgr + hoff + i * hsz, "GPU_HANDLE_ID", "pGpu", g["objgpu"])
            P(mgr + hoff + i * hsz, "GPU_HANDLE_ID", "gpuInstance", i)
        poff, pty = nv.member("OBJGPUMGR", "probedGpus")
        psz, pcap = nv.type_size(pty["subtype"]), int(pty["count"])
        slots = [(g["gpu_id"], g["dbdf"]) for g in gpus] + list(probed_extra)
        for i in range(pcap):
            a = mgr + poff + i * psz
            if i < len(slots):
                P(a, "PROBEDGPU", "gpuId", slots[i][0])
                P(a, "PROBEDGPU", "gpuDomainBusDevice", slots[i][1])
                P(a, "PROBEDGPU", "bInitAttempted", 1)
            else:
                P(a, "PROBEDGPU", "gpuId", tables.gpu_invalid_id)
        for path, v in (("numGpuHandles", len(gpus)), ("gpuAttachCount", len(gpus)),
                        ("gpuAttachMask", (1 << len(gpus)) - 1), ("deviceCount", len(gpus))):
            P(mgr, "OBJGPUMGR", path, v)
        for a, b in zip(gpus, gpus[1:]):
            P(a["nvl"], "nv_linux_state_t", "next", b["nvl"])
        if g_psys is not None:
            kb.w64(kb.map_at(g_psys, 8), sysobj)
        if nv_linux_devices is not None:
            kb.w64(kb.map_at(nv_linux_devices, 8), gpus[0]["nvl"] if gpus else 0)
        return {"objsys": sysobj, "gpu_mgr": mgr}
