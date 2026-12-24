"""Synthetic x86-64 kernel memory with known answers: 4-level page tables over a flat physical buffer, a direct map
(2 MiB pages), a kernel image window (4 KiB pages, KASLR-shifted), a bump allocator, ISF-driven struct writes, and
Linux objects laid out with a real kernel ISF (tasks, mm and VMAs, page caches, DMAR units, kernel modules with their
symbol tables and section bases, uname, boot time and boot id). The tests hand the image to Volatility (lime()), which
reads it.

    kb = X86Builder()
    va = kb.alloc(64)                       # direct-map VA
    kb.put(isf, va, "RsClient", "hClient", 0xc1d00001)
    kb.mem, kb.dtb, kb.kaslr                # the physical image Volatility reads, its CR3 and KASLR shift
"""
from __future__ import annotations

import struct

from nvforensics.addr import canon
from nvforensics.isf import Isf

PAGE = 4096
DM_BASE = 0xFFFF8D3780000000
KTEXT_LINK = 0xFFFFFFFF81000000


def field_size(isf: Isf, t: dict) -> int:
    k = t.get("kind")
    if k == "pointer":
        return isf.pointer_size()
    if k == "base":
        return int(isf.base_types[t["name"]]["size"])
    if k == "enum":
        return int(isf.enums[t["name"]]["size"])
    raise ValueError(f"field_size: unsupported kind {k!r}")


class X86Builder:
    def __init__(self, phys_size: int = 32 << 20, kaslr: int = 0x2A000000, ktext_pa: int = 0x200000,
                 ktext_size: int = 0x200000, heap_pa: int = 0x400000):
        self.mem = bytearray(phys_size)
        self.kaslr = kaslr
        self._next_table = PAGE
        self._table_limit = ktext_pa
        self.dtb = self._new_table()
        self._segs: list[tuple[int, int, int]] = []          # (va, size, pa)
        self.ktext_va = canon(KTEXT_LINK + kaslr)
        self.map(self.ktext_va, ktext_pa, ktext_size, PAGE)
        self.map(DM_BASE, 0, phys_size, 2 << 20)          # direct map of all physical memory, as the kernel's
        self._heap = DM_BASE + heap_pa
        self._heap_end = DM_BASE + phys_size
        self._ktext_next = self.ktext_va
        self._ktext_end = self.ktext_va + ktext_size

    # ------------------------------------------------------------------ page tables
    def _new_table(self) -> int:
        pa = self._next_table
        if pa + PAGE > self._table_limit:
            raise MemoryError("page-table arena full")
        self._next_table += PAGE
        return pa

    def new_root(self) -> int:
        """An empty top-level table (a process's CR3), in the page-table arena."""
        return self._new_table()

    def map(self, va: int, pa: int, size: int, page: int = PAGE, root: int | None = None) -> None:
        """Map [va, va+size) to pa in the kernel tables (or under `root`, e.g. a process's). Only kernel mappings are
        usable for writes through `write`/`put`."""
        if page not in (PAGE, 2 << 20, 1 << 30) or va % page or pa % page or size % page:
            raise ValueError("bad mapping")
        for off in range(0, size, page):
            self._map1(va + off, pa + off, page, self.dtb if root is None else root)
        if root is None or root == self.dtb:
            self._segs.append((canon(va), size, pa))

    def map_at(self, va: int, size: int = PAGE) -> int:
        """Back the kernel pages covering [va, va+size) with fresh zeroed memory (4 KiB pages); returns va.
        For fixed addresses such as symbols or the vmemmap."""
        start, end = va & ~(PAGE - 1), (va + size + PAGE - 1) & ~(PAGE - 1)
        for page_va in range(start, end, PAGE):
            try:
                self.pa(page_va)
                continue                       # already mapped
            except ValueError:
                pass
            self.map(page_va, self.pa(self.alloc(PAGE, PAGE)), PAGE)
        return va

    def _map1(self, va: int, pa: int, page: int, root: int) -> None:
        table = root
        for lvl, shift in ((4, 39), (3, 30), (2, 21), (1, 12)):
            slot = table + ((va >> shift) & 0x1FF) * 8
            if (1 << shift) == page:
                ps = 0x80 if lvl in (2, 3) else 0
                struct.pack_into("<Q", self.mem, slot, pa | 0x3 | ps)
                return
            (e,) = struct.unpack_from("<Q", self.mem, slot)
            if not e & 1:
                e = self._new_table() | 0x3
                struct.pack_into("<Q", self.mem, slot, e)
            table = e & 0x000FFFFFFFFFF000

    def pa(self, va: int) -> int:
        va = canon(va)
        for sva, size, spa in self._segs:
            if sva <= va < sva + size:
                return spa + (va - sva)
        raise ValueError(f"{va:#x} not mapped by the builder")

    # ------------------------------------------------------------------ allocation and writes
    def alloc(self, n: int, align: int = 16) -> int:
        a = (self._heap + align - 1) // align * align
        if a + n > self._heap_end:
            raise MemoryError("synthetic heap full")
        self._heap = a + n
        return a

    def alloc_ktext(self, n: int, align: int = 64) -> int:
        a = (self._ktext_next + align - 1) // align * align
        if a + n > self._ktext_end:
            raise MemoryError("synthetic kernel image window full")
        self._ktext_next = a + n
        return a

    def write(self, va: int, data: bytes) -> None:
        pa = self.pa(va)
        self.mem[pa:pa + len(data)] = data

    def w64(self, va: int, v: int) -> None:
        self.write(va, struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))

    def w32(self, va: int, v: int) -> None:
        self.write(va, struct.pack("<I", v & 0xFFFFFFFF))

    def cstr(self, s: str | bytes) -> int:
        b = s.encode() if isinstance(s, str) else s
        va = self.alloc(len(b) + 1, 8)
        self.write(va, b + b"\0")
        return va

    def put(self, isf: Isf, va: int, type_name: str, field: str, value: int) -> None:
        """Write a member (as C names it: inside anonymous structs too). A bitfield is written into its storage word,
        leaving the word's other bits as they are."""
        off, t = isf.member(type_name, field)
        if t.get("kind") == "bitfield":
            n = field_size(isf, t["type"])
            pos, ln = int(t["bit_position"]), int(t["bit_length"])
            pa = self.pa(va + off)
            word = int.from_bytes(self.mem[pa:pa + n], "little")
            mask = ((1 << ln) - 1) << pos
            value = (word & ~mask) | ((value << pos) & mask)
        else:
            n = field_size(isf, t)
        self.write(va + off, (value & ((1 << (8 * n)) - 1)).to_bytes(n, "little"))

    def lime(self) -> bytes:
        """The physical image as a one-segment LiME file (what avml writes), for Volatility's LimeLayer."""
        return struct.pack("<IIQQQ", 0x4C694D45, 1, 0, len(self.mem) - 1, 0) + bytes(self.mem)


# ---------------------------------------------------------------------- Linux objects with a real kernel ISF (slice)
VMEMMAP = 0xFFFFEA0000000000
MAPLE_LEAF_64, MAPLE_RANGE_64, MAPLE_ARANGE_64 = 1, 2, 3


class LinuxSynth:
    """Kernel objects laid out with a kernel ISF (e.g. contract/isf/kernel/*.slice.json.gz): tasks, an mm with its
    own page tables and a maple tree of VMAs, files with page caches (XArray + vmemmap struct pages), DMAR units.
    Every layout comes from the ISF; only the kernel's encodings (maple/XArray pointer tags) are written here."""

    def __init__(self, kb: X86Builder, isf: Isf):
        self.kb, self.k = kb, isf
        self.vmemmap = VMEMMAP
        self._ino = 0x1000
        if isf.has_symbol("vmemmap_base"):
            kb.w64(self.sym("vmemmap_base", 8), VMEMMAP)

    # ------------------------------------------------------------------ helpers
    def sym(self, name: str, size: int = 8) -> int:
        va = canon(self.k.symbol(name) + self.kb.kaslr)
        self.kb.map_at(va, size)
        return va

    def put(self, va: int, type_name: str, path: str, value: int) -> None:
        off, t = self.k.member(type_name, path)
        n = field_size(self.k, t)
        self.kb.write(va + off, (value & ((1 << (8 * n)) - 1)).to_bytes(n, "little"))

    def new(self, type_name: str, align: int = 64) -> int:
        return self.kb.alloc(self.k.sizeof(type_name), align)

    def link_list(self, head: int, elems: list[int], type_name: str, member: str) -> None:
        off = self.k.member_offset(type_name, member)
        nodes = [head] + [e + off for e in elems]
        for i, n in enumerate(nodes):
            self.kb.w64(n, nodes[(i + 1) % len(nodes)])
            self.kb.w64(n + 8, nodes[i - 1])

    # ------------------------------------------------------------------ tasks and processes
    def tasks(self, tasks: list[tuple[int, str, int]]) -> list[int]:
        """init_task at its symbol, then (pid, comm, mm) leaders on the heap, linked through tasks. Each task gets what
        Volatility's task_struct.is_valid() checks: readable signal and nsproxy, real_parent, active_mm == mm."""
        init = self.sym("init_task", self.k.sizeof("task_struct"))
        self.kb.write(init + self.k.member_offset("task_struct", "comm"), b"swapper/0".ljust(16, b"\0"))
        sig, ns = self.new("signal_struct"), self.new("nsproxy")
        out = []
        for pid, comm, mm in tasks:
            t = self.new("task_struct")
            self.put(t, "task_struct", "pid", pid)
            self.put(t, "task_struct", "tgid", pid)
            self.kb.write(t + self.k.member_offset("task_struct", "comm"), comm.encode()[:15].ljust(16, b"\0"))
            self.put(t, "task_struct", "mm", mm)
            self.put(t, "task_struct", "active_mm", mm)
            self.put(t, "task_struct", "signal", sig)
            self.put(t, "task_struct", "nsproxy", ns)
            self.put(t, "task_struct", "real_parent", init)
            out.append(t)
        self.link_list(init + self.k.member_offset("task_struct", "tasks"), out, "task_struct", "tasks")
        return out

    def mm(self, root: int) -> int:
        """mm_struct (256-aligned, as the maple root parent encoding needs) whose pgd is the page table `root`."""
        m = self.kb.alloc(self.k.sizeof("mm_struct"), 256)
        self.put(m, "mm_struct", "pgd", DM_BASE + root)       # pgd is the direct-map VA of the top-level table
        return m

    def vma(self, start: int, end: int, file: int = 0, pgoff: int = 0, flags: int = 0x73) -> int:
        v = self.new("vm_area_struct")
        for f, x in (("vm_start", start), ("vm_end", end), ("vm_flags", flags), ("vm_pgoff", pgoff),
                     ("vm_file", file)):
            self.put(v, "vm_area_struct", f, x)
        return v

    def maple(self, mm: int, leaves: list[list[int]], bad_parent: set[int] = frozenset(), arange: bool = True) -> None:
        """mm->mm_mt: an internal root over LEAF_64 nodes holding `leaves` (each <= 16 slot values). The root is
        MAPLE_ARANGE_64 (what mm_mt uses: MT_FLAGS_ALLOC_RANGE) or MAPLE_RANGE_64. Leaves whose index is in
        `bad_parent` get a parent pointer that does not point back (must be skipped)."""
        tree = mm + self.k.member_offset("mm_struct", "mm_mt")
        o_leaf = self.k.member_offset("maple_node", "mr64.slot")
        o_root = self.k.member_offset("maple_node", "ma64.slot" if arange else "mr64.slot")
        rtype = MAPLE_ARANGE_64 if arange else MAPLE_RANGE_64
        root = self.kb.alloc(self.k.sizeof("maple_node"), 256)
        self.put(root, "maple_node", "parent", (tree & ((1 << 48) - 1)) | 1)          # MA_ROOT_PARENT
        for i, slots in enumerate(leaves):
            leaf = self.kb.alloc(self.k.sizeof("maple_node"), 256)
            parent = root if i not in bad_parent else root + 0x1000
            # ma_parent_ptr under a 64-bit node: type 0b110 in bits 0-2, the slot in bits 3-6 (lib/maple_tree.c)
            self.put(leaf, "maple_node", "parent", (parent & ((1 << 48) - 1)) | (i << 3) | 6)
            for j, v in enumerate(slots):
                self.kb.w64(leaf + o_leaf + 8 * j, v)
            self.kb.w64(root + o_root + 8 * i, leaf | (MAPLE_LEAF_64 << 3))
        self.put(tree, "maple_tree", "ma_flags", (2 << 2) | 1)                         # height 2, ALLOC_RANGE
        self.put(tree, "maple_tree", "ma_root", root | (rtype << 3) | 2)

    # ------------------------------------------------------------------ page cache
    def page(self, pfn: int, mapping: int, index: int) -> int:
        p = self.kb.map_at(self.vmemmap + pfn * self.k.sizeof("page"), self.k.sizeof("page"))
        self.put(p, "page", "mapping", mapping)
        self.put(p, "page", "index", index)
        return p

    def file(self, pages: dict[int, int], size: int, extra: dict[int, int] | None = None) -> int:
        """file -> inode -> address_space whose XArray holds struct pages for {index: pfn}, as many levels as the
        largest index needs (64 slots per node); `extra` puts raw slot values (e.g. sibling entries) at indices."""
        f, ino, mp = self.new("file"), self.new("inode"), self.new("address_space")
        self.put(f, "file", "f_inode", ino)
        self.put(ino, "inode", "i_size", size)
        self._ino += 1
        self.put(ino, "inode", "i_ino", self._ino)                  # Volatility's inode.is_valid wants i_ino > 0
        self.put(ino, "inode", "i_mapping", mp)
        self.put(mp, "address_space", "nrpages", len(pages))
        o_slots = self.k.member_offset("xa_node", "slots")
        entries = {i: self.page(pfn, mp, i) for i, pfn in pages.items()}
        entries.update(extra or {})
        top = max(entries) if entries else 0
        shift = 0
        while top >> (shift + 6):
            shift += 6

        def build(sh: int, base: int, keys: list[int]) -> int:
            node = self.new("xa_node")
            self.put(node, "xa_node", "shift", sh)
            for idx in sorted({(k - base) >> sh for k in keys}):
                sub = [k for k in keys if (k - base) >> sh == idx]
                if sh == 0:
                    v = entries[sub[0]]
                else:
                    v = build(sh - 6, base + (idx << sh), sub) | 2
                self.kb.w64(node + o_slots + 8 * idx, v)
            return node

        self.put(mp, "address_space", "i_pages.xa_head", build(shift, 0, list(entries)) | 2)
        return f

    # ------------------------------------------------------------------ identity: uname, boot time, boot id
    def uts(self, **fields: str) -> int:
        """init_uts_ns.name fields (sysname, nodename, release, version, machine, domainname)."""
        ns = self.sym("init_uts_ns", self.k.sizeof("uts_namespace"))
        for f, v in fields.items():
            self.kb.write(ns + self.k.member_offset("uts_namespace", f"name.{f}"), v.encode()[:64] + b"\0")
        return ns

    def boottime(self, epoch_ns: int, slept_ns: int = 0, now_s: int | None = None, mono_s: int | None = None) -> int:
        """tk_core.timekeeper so that offs_real - offs_boot (the wall-clock boot time Volatility reports) = epoch_ns;
        now_s / mono_s: the clock at capture (xtime_sec, ktime_sec)."""
        t = self.k.symbols["tk_core"]["type"]["name"]
        va = self.sym("tk_core", self.k.sizeof(t))
        self.put(va, t, "timekeeper.offs_boot", slept_ns)
        self.put(va, t, "timekeeper.offs_real", epoch_ns + slept_ns)
        if now_s is not None:
            self.put(va, t, "timekeeper.xtime_sec", now_s)
        if mono_s is not None:
            self.put(va, t, "timekeeper.ktime_sec", mono_s)
        return va

    def boot_id(self, raw: bytes) -> int:
        va = self.sym("sysctl_bootid", 16)
        self.kb.write(va, bytes(raw))
        return va

    # ------------------------------------------------------------------ kernel modules
    def module(self, name: str, *, version: str | None = None, srcversion: str | None = None, taints: int = 0,
               mem: dict[str, tuple[int, int]] | None = None, sections: dict[str, int] | None = None,
               symbols: list[tuple[str, int, str]] = ()) -> int:
        """A struct module as Volatility's module extension reads it: name, version and srcversion strings, taints,
        mem[] (6.4+: {"MOD_TEXT": (base, size), ...}), sect_attrs (section name -> load address, as
        /sys/module/<name>/sections shows), and kallsyms: the module's own symbol table, (name, absolute address,
        kallsyms type letter) — what /proc/kallsyms prints for the module. Link the results with modules()."""
        m = self.new("module")
        self.kb.write(m + self.k.member_offset("module", "name"), name.encode()[:55] + b"\0")
        if version is not None:
            self.put(m, "module", "version", self.kb.cstr(version))
        if srcversion is not None:
            self.put(m, "module", "srcversion", self.kb.cstr(srcversion))
        self.put(m, "module", "taints", taints)
        self.put(m, "module", "mkobj.mod", m)
        types, o_mem, msz = self.k.enum("mod_mem_type"), self.k.member_offset("module", "mem"), \
            self.k.sizeof("module_memory")
        for typ, (base, size) in (mem or {}).items():
            self.put(m + o_mem + types[typ] * msz, "module_memory", "base", base)
            self.put(m + o_mem + types[typ] * msz, "module_memory", "size", size)
        secs = list((sections or {}).items())
        esz = self.k.sizeof("module_sect_attr")
        sa = self.kb.alloc(self.k.sizeof("module_sect_attrs") + max(1, len(secs)) * esz, 64)
        self.put(sa, "module_sect_attrs", "nsections", len(secs))
        o_attrs = self.k.member_offset("module_sect_attrs", "attrs")
        for i, (sname, addr) in enumerate(secs):
            self.put(sa + o_attrs + i * esz, "module_sect_attr", "battr.attr.name", self.kb.cstr(sname))
            self.put(sa + o_attrs + i * esz, "module_sect_attr", "address", addr)
        self.put(m, "module", "sect_attrs", sa)
        strtab, syms, typetab = bytearray(b"\0"), [bytes(24)], bytearray(b"\0")
        for sname, addr, letter in symbols:
            info = (1 if letter.isupper() else 0) << 4 | (2 if letter in "tT" else 1)    # STB_GLOBAL/LOCAL, FUNC/OBJECT
            syms.append(struct.pack("<IBBHQQ", len(strtab), info, 0, 1, addr & 0xFFFFFFFFFFFFFFFF, 8))
            strtab += sname.encode() + b"\0"
            typetab.append(ord(letter))
        st, sb, tb = self.kb.alloc(24 * len(syms), 8), self.kb.alloc(len(strtab), 8), self.kb.alloc(len(typetab), 8)
        self.kb.write(st, b"".join(syms))
        self.kb.write(sb, bytes(strtab))
        self.kb.write(tb, bytes(typetab))
        ks = self.new("mod_kallsyms")
        for f, v in (("symtab", st), ("num_symtab", len(syms)), ("strtab", sb), ("typetab", tb)):
            self.put(ks, "mod_kallsyms", f, v)
        self.put(m, "module", "kallsyms", ks)
        return m

    def modules(self, mods: list[int]) -> None:
        """The kernel's `modules` list, in this order."""
        self.link_list(self.sym("modules", 16), mods, "module", "list")

    # ------------------------------------------------------------------ VT-d
    def dmar_units(self, units: list[tuple[str, int, int | None]]) -> list[int]:
        """dmar_drhd_units list of (name, ecap, root table PA or None for a unit without an iommu)."""
        head = self.sym("dmar_drhd_units", 16)
        out = []
        for i, (name, ecap, root_pa) in enumerate(units):
            u = self.new("dmar_drhd_unit")
            self.put(u, "dmar_drhd_unit", "reg_base_addr", 0xFED90000 + 0x1000 * i)
            if root_pa is not None:
                io = self.new("intel_iommu")
                self.kb.write(io + self.k.member_offset("intel_iommu", "name"), name.encode()[:12] + b"\0")
                self.put(io, "intel_iommu", "seq_id", i)
                self.put(io, "intel_iommu", "ecap", ecap)
                self.put(io, "intel_iommu", "root_entry", DM_BASE + root_pa)
                self.put(u, "dmar_drhd_unit", "iommu", io)
            out.append(u)
        self.link_list(head, out, "dmar_drhd_unit", "list")
        return out
