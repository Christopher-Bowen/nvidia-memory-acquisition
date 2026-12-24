# `nvfbce`: what it assumes about the driver, at 570.133.07, 580.178.04 and 550.163.01

Stage 4 PR 4-2a, doc only. The split (C 2026-10-26 16:38, "the proposed split is good"): 4-2a is this audit; 4-2b is C's
choice, after it, between (a) a repo copy of `nvfbce` and its tool with `session.py --reader nvfbce`, and (b) rebasing
gpu-tlb's `nvidia-uvm` patch per version. Tags: [D] read from a source line or an ISF field · [A] assessment ·
[H] C's decision.

## Bottom line [A]

- **The default path holds at all three tags.** That is tier 3 (`memmgrMemRead` through RM's staging buffer), the
  exclusive API lock and no `--strict`. Every driver assumption on it is the same at 570.133.07, 580.178.04 and
  550.163.01, or differs only cosmetically. **Addendum 2026-10-27:** at 550 that path reads about 50 times slower,
  through an uncached staging buffer, which the session's throughput floor then cannot use (§8).
- **Two assumptions are wrong.** Both are on paths the operator opts into:
  1. `--lock-read`, at every tag. The tool passes the lock module as 0 (`RM_LOCK_MODULES_NONE`); `RM_LOCK_MODULES_MEM`
     is 0x2000. With 0, RM grants the shared API lock that it would otherwise turn into an exclusive one (§2.1).
  2. `--try-tiers`, at 550.163.01, while RM has parked its CeUtils across a suspend. The module takes the first CeUtils
     pointer it finds in `MemoryManager`, and at 550 that is then the parked one (§2.2).
- **One is refused cleanly.** `--strict` at 550.163.01 fails at setup, before any read: the descriptor's `Size` and
  `_addressSpace` sit 8 bytes lower there (§2.3).
- **The kernel side has a problem too.** Since Linux 6.6, `__symbol_get` refuses any symbol that is not exported
  GPL-only, and nvidia.ko exports its anchor with plain `EXPORT_SYMBOL`. So on the box's 6.8 kernels the module's pin
  of nvidia.ko fails. It warns and runs unpinned (§3).
- **The comments and the numbers come from different trees.** The comments cite 610.57.04's source; the tool's fixed
  numbers are 570.133.07's.
- **For 4-2b:** nothing here rules out the repo copy, (a). §7 lists what that copy has to change.

## 1. Inputs and method

- **The tool.** `nvfbce.c` `e40456f5bd6be59d` (1,655 lines) and `nvfbce_test.c` `c3d028ff9ea3b459` (1,505 lines):
  `test_mem_src`'s copies, hashed at B0 (`docs/runs` 2026-10-26), staged read-only and not in the repo. `c:` is
  `nvfbce.c` and `t:` is `nvfbce_test.c`.
- **The driver.** Source at the tag commits: 570.133.07 `c5e439fe`, 580.178.04 `c8e69982`, 550.163.01 `23e9e762`.
  Layouts are the `user_types` and `symbols` of `contract/isf/matrix/nvidia-<tag>.json.gz`.
- **Who did what.**
  - An audit agent (claude-opus-5-5, working read-only) drafted the 78 rows from the two files, the three trees and
    the ISFs.
  - The builder re-checked, against source and ISF [D]:
    - every `differs` and `absent` row;
    - the `same` rows that a repo copy would rest on: K1.1–K1.13, K2.3–K2.10, V3.3, V3.6–V3.8, V3.10, V3.11,
      V3.13–V3.15, V3.17, V3.19–V3.23, B4.1–B4.3, B4.5, B4.9, B4.11, B4.18 and B4.22.
  - The other `same` rows are the agent's alone.
  - Nothing was compiled, loaded or run, and there was no box step.
- **Four kinds of assumption:**
  1. RM functions called through kallsyms addresses, the data anchors, and the pin symbol;
  2. layouts and offsets compiled into the module;
  3. values the userspace tool fixes and passes down;
  4. behaviour the comments claim.
- **Verdicts:** `same`, `differs` or `absent`. A difference is `wrong` (a wrong RM call or a wrong value used),
  `refused` (the tool stops before reading) or `cosmetic`. A comment whose cited code moved to another line is `same`.
- **Driver paths**, relative to the tag root:

| abbrev | path |
|---|---|
| MU | `src/nvidia/src/kernel/gpu/mem_mgr/mem_utils.c` |
| CU | `src/nvidia/src/kernel/gpu/mem_mgr/ce_utils.c` |
| MM | `src/nvidia/src/kernel/gpu/mem_mgr/mem_mgr.c` |
| LK | `src/nvidia/src/kernel/core/locks.c` |
| RA | `src/nvidia/src/kernel/rmapi/rmapi.c` |
| RL | `src/nvidia/src/kernel/rmapi/resource_list.h` |
| ESC | `src/nvidia/arch/nvalloc/unix/src/escape.c` |
| NVOS | `src/common/sdk/nvidia/inc/nvos.h` |
| G/ | `src/nvidia/generated/` |

**Counts** (78 rows: kind 1 has 14, kind 2 has 10, kind 3 has 31, kind 4 has 23):

| tag | same | differs | absent | wrong | refused |
|---|---|---|---|---|---|
| 570.133.07 | 68 | 8 | 2 | V3.9 (with `--lock-read`) | — |
| 580.178.04 | 70 | 7 | 1 | V3.9 (with `--lock-read`) | — |
| 550.163.01 | 62 | 14 | 2 | V3.9 (with `--lock-read`); K2.9 (with `--try-tiers`, CeUtils parked) | V3.5 (`--strict`) |

## 2. Wrong or refused

### 2.1 `--lock-read`: the lock module is 0, not `RM_LOCK_MODULES_MEM` (V3.9, every tag) [D]

- **The tool.** `t:216` reads `#define RM_LOCK_MODULES_MEM 0u /* value is cosmetic (tracing only) */`. `t:852`
  passes it down as `lock_module`. The module hands it to `rmapiLockAcquire` (`c:601`, `c:652`, `c:1137`, `c:1203`)
  and to `rmGpuLocksAcquire` (`c:1140`, `c:1209`).
- **The driver.** `RM_LOCK_MODULES_MEM` is `RM_LOCK_MODULE_VAL(0x000020, 0x00)` = 0x2000. The value 0 is
  `RM_LOCK_MODULES_NONE`. Both are defined in `src/nvidia/inc/kernel/rmapi/rmapi.h`: :372/:375/:388 at 570, :375/:378/:391
  at 580, :342/:345/:358 at 550.
- **Why the value matters.** When READ is requested and the module is not NONE, `rmapiLockAcquire` clears
  `RMAPI_LOCK_FLAGS_READ` unless one of two things holds:
  - `_READ_FORCE` is passed and `PDB_PROP_SYS_ENABLE_FORCE_SHARED_LOCK` is set;
  - the module's group is in `apiLockModuleMask`.

  The check is at RA:572-580 at 570 and 580, and RA:632-638 at 550. The mask defaults to `GRP(RM_LOCK_MODULES_CLIENT)`
  = 0x2 (`src/nvidia/src/kernel/core/system.c`:422, :422, :418), so a READ request from MEM (group 0x20) becomes WRITE.
  Linux does not change the flags (`osApiLockAcquireConfigureFlags` returns them as given; `arch/nvalloc/unix/src/os.c`
  :2839 at 570).
- **Where the comment is right.** For the GPU locks the module argument is unused (`_rmGpuLocksAcquire`, LK:713-1152 at
  570).
- **Consequence [A].**
  - With the default WRITE lock: none.
  - With `--lock-read`: the tool holds a shared API lock around `memmgrMemRead` and `ceutilsMemcopy`, where RM's own
    policy would have held an exclusive one. This is the case the tool's own BUG-4 comment warns about (`t:208-211`).

### 2.2 550.163.01 with `--try-tiers`: the parked CeUtils (K2.9) [D, reachability A]

- **Two CeUtils pointers at 550.** `MemoryManager` holds `pCeUtils` @0x810 and `pCeUtilsSuspended` @0x818 (ISF;
  G/g_mem_mgr_nvoc.h:574-575). At 570 and 580 it holds only `pCeUtils` (@0x2f0, @0x498).
- **What RM does across a suspend.** A PRESERVING state unload calls `memmgrDestroyCeUtils(pMemoryManager,
  !IS_VIRTUAL(pGpu))` (MM:683). That moves `pCeUtils` into `pCeUtilsSuspended` and clears `pCeUtils` (MM:3777-3790).
  `memmgrInitCeUtils` moves it back on resume (MM:3751-3755).
- **What the module does.** `lookup_ceutils()` (`c:776-786`) returns the first member of `MemoryManager` whose class is
  CeUtils (`nvoc_find_member2`, `c:445-467`). It is resolved again under the RM locks for every copy (`c:1152`). While
  the CeUtils is parked, the first match is `pCeUtilsSuspended`, and tier 1 calls `ceutilsMemcopy_IMPL` on it
  (`c:1154-1165`).
- **When it can happen.**
  - Only with `--try-tiers`: tiers 1 and 2 need the sysmem destination that option allocates (`t:735`; `c:1128`).
  - Only during a PRESERVING unload with userspace still running, such as runtime D3 or GC6 [A]. The source does not
    say whether this desktop GA106 ever enters that state.

### 2.3 550.163.01 with `--strict`: refused (V3.5) [D]

- **The tool.** `--strict` fixes `OFF_MEMDESC_SIZE` at 0x30 and `OFF_MEMDESC_ADDRSP` at 0x70 (`t:511-512`). Those are
  `Size` and `_addressSpace` at 570 and 580.
- **The driver at 550.** `MEMORY_DESCRIPTOR.Size` is at 0x28 and `_addressSpace` at 0x68. At 0x30 sits `ActualSize`,
  and at 0x70 sits `_gpuP2PCacheAttrib`. `memdescCreate` sets that field to `NV_MEMORY_UNCACHED` = 1
  (`src/nvidia/src/kernel/gpu/mem_mgr/mem_desc.c`:372; `src/nvidia/inc/kernel/os/nv_memory_type.h`:31), which is never
  `ADDR_FBMEM` (2).
- **Consequence.** `memdesc_looks_right` rejects every candidate (`c:578-586`), so `resolve_memdesc` finds none and
  returns -ENOENT (`c:697-712`). SETUP fails before any read. Without `--strict`, nothing changes. The tool's help calls
  `--strict` "RECOMMENDED" and says its offsets are 570's (`t:588-589`).

## 3. The kernel: pinning nvidia.ko

- **How the module pins nvidia.ko [D].** It calls `__symbol_get("nvUvmInterfaceSessionCreate")` (`c:280-316`).
  nvidia.ko exports that symbol with plain `EXPORT_SYMBOL` at all three tags
  (`kernel-open/nvidia/nv_uvm_interface.c`:219, :218, :219). `kernel-open/nvidia` has no `EXPORT_SYMBOL_GPL` at all.
- **What changed in the kernel.**
  - [D] Linux commit 9011e49d54dc, "modules: only allow symbol_get of EXPORT_SYMBOL_GPL modules" (Christoph Hellwig,
    2023-08-01), makes `__symbol_get` fail for any symbol that is not GPL-only. It prints `failing symbol_get of
    non-GPLONLY symbol <name>.` (the patch; a 6.5.2 regression report quotes the line, 2023-09-07).
  - [A] It reached mainline in the 6.6 merge window: 6.5.2 carried it as a stable backport.
- **On the box [A].** Its kernels are 6.8.0 (107 for 570, 106 for the new drivers), so the pin fails:
  - the kernel prints that line;
  - the module prints `could not pin nvidia.ko` and carries on (`c:313-315`);
  - nvidia.ko must not be unloaded while nvfbce is configured.

  B1's dmesg will show whether this holds.
- **Sources:**
  - the patch: <https://git.beagleboard.org/beagleboard/linux/-/commit/9011e49d54dcc7653ebb8a1e05b5badb5ecfa9f9.patch>;
  - the 6.5.2 report: <https://lore.kernel.org/lkml/20230907084135.02d97441@mir/>.

## 4. Cosmetic differences [D]

- **K2.1, 550:** `TRANSFER_SURFACE` is 16 B {`pMemDesc`, `offset`}, with no mapping fields. RM reads only that prefix of
  the module's zeroed 32-byte struct.
- **K2.2, 570 and 550:** `CEUTILS_MEMCOPY_PARAMS` is 80 B with no completion-callback fields. In the module's 96-byte
  layout, which matches 580's, offsets 0x00–0x37 are identical. The module sets 0x00–0x2f and zeroes the rest, so RM
  sees `bSecureCopy`, `bEncrypt`, `authTagAddr` and `encryptIvAddr` as 0.
- **K2.6, 550:** `FB_REGION_DESCRIPTOR` has no `bPreserveOnSuspend` (+0x25 is padding). Every offset the module reads
  (0, 8, 0x18, 0x22; stride 40) is identical.
- **V3.1, 580 and 550:** `OFF_OBJGPU_MEMMGR` 0x1810 is right only at 570. At 580 the field is at 0x1950, and 0x1810 is
  `pIOApertures[4]`. At 550 it is at 0x16b8, and 0x1810 is `gpuClData.upstreamPort.addr.domain`. The tool never uses
  the value: `t:661` always sends the MemoryManager class id, so the module takes the class scan (`c:1337`).
- **V3.21, 550:** `NV0000_ALLOC_PARAMETERS` is 108 B (no `pOsPidInfo`), not 120. RM rewrites a user root alloc to
  `NV01_ROOT_CLIENT` (ESC:395), whose parameter is `RS_OPTIONAL(NvHandle)` (RL:84-86).
- **B4.4, every tag:** the scrubber creates its own CeUtils (`objCreate(&pScrubber->pCeUtils, …)`,
  `mem_scrub.c`:180, :181, :176). It does not use `pMemoryManager->pCeUtils`.
- **B4.6, 570 and 580:** `memmgrMemRead_IMPL` retries a failed read in 1 MiB blocks
  (`memmgrMemReadOrWriteInBlocks`; MU:1255 at 570). So a large request does not simply fail with NV_ERR_NO_MEMORY, and
  the tool's 16 MiB cap is conservative. 550 has no retry (MU:1194-1209).
- **B4.8, every tag (absent):** the cited `spdm_gh100.c:1451` assertion is not in the `memmgrMemRead` caller at any of
  the three tags. At 580 the assertion exists at :1424, in `spdmSendCtrlCall_GH100`, a different function.
- **B4.10, every tag:** `ceutilsMemcopy_IMPL` checks offset and length against both descriptors itself (CU:598-612 at
  570). So the module's own bounds check is a second guard, not the only one.
- **B4.12, 570 and 550:** `OBJSYS` begins with `__nvoc_rtti` alone, not with the `{__nvoc_metadata_ptr; __nvoc_rtti}`
  union the comment quotes; that union exists at 580. The chase the module makes (obj+0 → +0 → class def) is right at
  all three tags (K2.3).
- **B4.14, 550:** a suspend parks the CeUtils rather than destroying it. Re-resolving it under the locks still works;
  the hazard this creates is §2.2.
- **B4.15, every tag:** `mem_mgr_gsp_client.c` zeroes `Ram.fbUsableMemSize` (:79) and then adds every non-reserved
  region back (:104, :102 at 550). The tool never reads it.
- **B4.17, every tag:** `memmgrGetMemTransferType` reads `pCeUtils` with no lock of its own (MU:89, :93, :81). It relies
  on the caller's locks, and the module holds them.
- **B4.21, 570 and 550 (absent):** the cited `os_desc_mem.c` code that gives FILE_HANDLE descriptors a user CPU mapping
  exists only at 580 (:168-172). Route 4 maps the dma-buf itself.
- **§0, the comments' citations:** they land on the cited code at 610.57.04:
  - `resource_list.h:2378` and `srcs.mk:656` at 610 only;
  - `g_system_nvoc.h:326` and `ce_utils.c:803` at 595 and 610;
  - `spdm_gh100.c:1451` from 590.

  At 570.133.07 those lines are other code. The tool's fixed numbers are 570's (`OFF_OBJGPU_MEMMGR`, the `--strict`
  offsets).

## 5. What holds at all three tags [D]

- **Calls.**
  - The ten RM functions have the signatures the module casts them to:
    - `memmgrMemRead_IMPL(MemoryManager*, TRANSFER_SURFACE*, void*, NvU64, NvU32)`;
    - `memmgrMemCopy_IMPL(…, pDst, pSrc, NvU32 size, NvU32)`;
    - `ceutilsMemcopy_IMPL(CeUtils*, CEUTILS_MEMCOPY_PARAMS*)`;
    - `serverutilGetResourceRef`, `rmapiLockAcquire(NvU32, NvU32)`, `rmapiLockRelease`, `rmGpuLocksAcquire`,
      `rmGpuLocksRelease(NvU32, OBJGPU*)`, `rmapiLockIsOwner` and `rmGpuLockIsOwner`.
  - All ten are global definitions.
  - `g_pSys` is a global `OBJSYS*`.
  - The five `__nvoc_class_def_*` symbols are global data.
  - Every one of these names is in each ISF's `symbols`.
- **Identity.** The NVOC chase is obj+0 → (`NVOC_RTTI*` at 570 and 550, the metadata block with an inline `rtti` at 580)
  +0 → `pClassDef`. In the class def, `classInfo.size` is at 0 and `classId` at 4, a full u32 at these tags. The class
  ids are the same at all three tags: OBJSYS 0x40e2c8, OBJGPU 0x7ef3cb, MemoryManager 0x22ad47, CeUtils 0x8b8bae.
- **Discovery.**
  - The chain is `OBJSYS.pGpuMgr` → `OBJGPUMGR.gpuHandleIDList[].pGpu`, with `GPU_HANDLE_ID` 16 B and `pGpu` at 0. The
    module scans by class and fixes no offset: `pGpuMgr` is at 0x1e0, 0x1d8 and 0x1f8, and the list at 0x3ed50, 0x3ef58
    and 0x3e650.
  - `classInfo.size` bounds every member scan: MemoryManager is 2,904 / 3,344 / 4,216 B, well under the 1 MiB cap.
- **The memdesc route.**
  - `RsResourceRef.pResource` is at 8.
  - `MEMORY_DESCRIPTOR.pGpu` is at 0.
  - `Memory.pMemDesc` lies 0x148, 0x108 and 0x348 past the RsResource base, inside the 1,024-byte scan.
- **The region table.**
  - `MemoryManager.Ram` is at 0x670, 0x820 and 0xb98, with the same inner offsets at every tag: `fbTotalMemSizeMb` +8,
    `numFBRegions` +0x30, `fbRegion[16]` +0x38.
  - `FB_REGION_DESCRIPTOR` is 40 B: base 0, limit 8, `bRsvdRegion` 0x18, `bProtected` 0x22.
  - `MAX_FB_REGIONS` is 16.
- **Constants.**
  - `RMAPI_LOCK_FLAGS_READ` = `NVBIT(1)`, `_WRITE` = 0, `GPUS_LOCK_FLAGS_NONE` = 0.
  - `TRANSFER_FLAGS_PREFER_CE` = `NVBIT32(6)`, `ADDR_FBMEM` = 2.
  - The escape numbers: `'F'`, base 200, CARD_INFO +0, REGISTER_FD +1, ATTACH_GPUS_TO_FD +12, RM_FREE 0x29, RM_ALLOC
    0x2B.
  - The classes: NV01_ROOT 0, NV01_DEVICE_0 0x80, NV20_SUBDEVICE_0 0x2080, NV01_MEMORY_LOCAL_PHYSICAL 0xc2.
  - The ioctl structs the tool defines: NVOS21 32 B, NVOS00 16 B, NV0080 56 B, NV2080 4 B, physmem params 24 B, OS
    descriptor params 40 B.
- **Behaviour.**
  - `memmgrMemRead` picks CE only with PREFER_CE and a CeUtils present, else it falls back to the CPU (BAR) path and
    still returns NV_OK (MU:56-116 at 570). This is the silent fallback the session's throughput floor exists for. At
    545–550 the floor cannot tell the two apart, and need not (§8).
  - `memmgrCheckSurfaceBounds` checks every memmgr transfer.
  - With flags 0, `ceutilsMemcopy` is synchronous.
  - `rmapiLockAcquire` asserts that no GPU lock is held (RA:566; :626 at 550), so the lock order is the API lock, then
    the GPU locks.
  - The physical-memory descriptor is `ADDR_FBMEM` at `heapBase`, of `heapGetSize()` bytes (`phys_mem.c`:90, :170 at
    570).

## 6. What only the box can show (B1)

- **`heapBase` is 0 and `memSize` equals the FB size**, so a descriptor offset is a physical address. The tool's
  manifest takes file offset = physical address as given once `--start` is 0 (`t:358-368`, `t:412-421`), but the
  descriptor starts at `heapBase` (B4.22), which is a runtime value.
- **`heapGetSize() >> 20` equals `Ram.fbTotalMemSizeMb`.** The module anchors the region table on that equality
  (`c:896`).
- **The pin (§3):** whether dmesg shows `failing symbol_get of non-GPLONLY symbol nvUvmInterfaceSessionCreate.` and the
  module's `could not pin`.
- **The regions' `bProtected` and alignment as GSP supplies them** (`c:839-848`).
- **550 only:** whether the box ever enters the parked-CeUtils state (§2.2).

## 7. What it means for 4-2b [A]

**(a) A repo copy.** It keeps the default path, which holds at all three tags. It would change these:
- **Lock module.** Take `RM_LOCK_MODULES_MEM` from the tag's generated tables (a new constant), or drop `--lock-read`.
- **CeUtils.** Read `MemoryManager.pCeUtils` at its ISF offset, never the first class match. This closes §2.2.
- **ISF offsets.** Pass the offsets the module now compiles in, and the ones `--strict` fixes, from the profile:
  - `TRANSFER_SURFACE` and `CEUTILS_MEMCOPY_PARAMS` sizes;
  - the `Ram` and region offsets;
  - `MEMORY_DESCRIPTOR.Size` and `_addressSpace`;
  - OBJGPU's `pMemoryManager`, by the compat table's route.

  "Hard coding is not good" asks for this anyway, and it closes §2.3 and V3.1.
- **Pin.** Pin nvidia.ko by a means a 6.8 kernel allows (§3). The mechanism goes in 4-2b's scope, stated before it is
  built.
- **Comments.** Write them against each tag's source, not 610's.
- **Carried over from the plan (§4), unchanged:**
  - both halves are rebuilt together, because the two `nvfbce_setup` structs share one ioctl number;
  - the tool needs `kptr_restrict` 0 (`t:602`), so the session sets it for the read and restores it after
    (superseded, G4 correction, R-b A-N2: B1pre showed the reader needs no change, and the session sets nothing; the
    reader's README: "No `kptr_restrict` change");
  - the gates are size, holes, Xid and the canary, never the exit code.
- **B1's checks.** Add the five runtime checks of §6.

**(b) The rebase.** The audit does not bear on it. Its costs stand as the plan gives them: about a day per version [A,
roadmap], and stock-driver acquisition (exit item 5) stays not demonstrated.

## 8. Addendum 2026-10-27: the staging buffer is uncached at 535–550 [D source; box runs B5 and B5r]

The audit checked that the default path holds at 550 (B4.5, B4.6), not how fast it is; the reader's README noted the
uncached buffer at 4-2b-2's review (2026-10-26), and B5's floor did not carry the note. Box run B5 read part A at
7.9 MiB/s at 550.163.01, against 409.5 at 570 (B1) and 408.7 at 580 (B3), and stopped at the session's floor of 200;
B5r read it at 8.1 with a floor of 5 (DECISIONS 2026-10-27). No Xid, lockup or stall in either.

- **The buffer.** `_memmgrAllocAndMapSurface` creates the per-call staging buffer with `memdescCreate(…, ADDR_SYSMEM,
  NV_MEMORY_UNCACHED, MEMDESC_FLAGS_ALLOC_IN_UNPROTECTED_MEMORY)` at 550 (MU:143) and `NV_MEMORY_CACHED` at 570 (MU:155)
  and 580 (MU:165). Each `memmgrMemRead` on the copy-engine path then, in `_memmgrMemReadOrWriteUsingStagingBuffer`
  (MU:620-660 at 550): allocates the buffer, maps it, clears it (`portMemSet`), copies into it with the copy engine,
  copies out of it with the CPU (`portMemCopy`), unmaps and frees it. The kernel interface sets an uncached
  allocation's pages UC when it is made and WB when it is freed (`kernel-open/nvidia/nv-vm.c`:610, :652 at 550).
- **Across the 19 trees:** uncached at 535.309.01, 545.29.06 and 550.163.01; cached from 555.58.02 on. 515–530 have no
  such helper; the prefer-CE branch the module passes for (`TRANSFER_FLAGS_PREFER_CE`) exists from 545. So of the tags
  the module can read, 545 and 550 copy through an uncached buffer.
- **Why it is slow** [A]: the CPU reads uncached memory one bus transaction at a time, and each 1 MiB read changes the
  buffer's page attributes twice, each change flushing every CPU's TLB and caches; the screen lagged through B5's read.
  That puts the copy engine below the CPU path (BAR1, about 85 MiB/s) at 545–550.
- **What it changes.** §5's fallback is still silent, and at 545–550 the throughput floor cannot catch it. It need not:
  at 545 and 550 `memmgrGetMemTransferType` returns the copy engine whenever PREFER_CE is passed and `pCeUtils` is set,
  with no other test (MU:69-84; 555 on also tests the compressible kind), and the module refuses a NULL `pCeUtils` under
  RM's locks before every read (`tools/acquire/rmread/nvf_rmread_chase.h`). A check that does not rest on the rate is
  possible [A, not built]: `CeUtils.lastSubmittedPayload` advances on every copy-engine submission (`ce_utils.c`:506-507,
  :614-615 at 550 and 570) and is a CeUtils field from 535.309.01 on, so the module could read it before and after each
  read. It belongs to the work on acquisition across releases.

## Appendix: the rows

### A.1 Kind 1: RM functions called through kallsyms addresses, data anchors, the pin symbol

All `same` at the three tags. The source lines are 570 / 580 / 550.

| # | assumption | tool | driver, 570 / 580 / 550 |
|---|---|---|---|
| K1.1 | `memmgrMemRead_IMPL`: `s32(pMM, TRANSFER_SURFACE*, void *buf, u64 size, u32 flags)`; required | c:202-203, c:1224; t:637 | MU:1237 / 1247 / 1194 |
| K1.2 | `memmgrMemCopy_IMPL`: `s32(pMM, pDst, pSrc, u32 size, u32 flags)`, dst before src; optional | c:204-205, c:1185; t:628 | MU:1066 / 1076 / 1092 |
| K1.3 | `ceutilsMemcopy_IMPL`: `s32(pCeUtils, pParams)`; optional | c:206, c:1165; t:627 | CU:561 / 683 / 560 |
| K1.4 | `serverutilGetResourceRef`: `s32(u32 hClient, u32 hObject, void **ppRef)`, under the API lock only | c:207, c:604, c:657; t:638 | `rmapi/rs_utils.c`:28 (all three) |
| K1.5 | `rmapiLockAcquire`: `s32(u32 flags, u32 module)` | c:208; t:639 | RA:551 / 551 / 614 |
| K1.6 | `rmapiLockRelease`: `void(void)` | c:209; t:640 | RA:700 / 700 / 758 |
| K1.7 | `rmGpuLocksAcquire`: `s32(u32 flags, u32 module)`, all GPU locks | c:210; t:641 | LK:1158 / 1166 / 1174 (`GPUS_LOCK_ALL`) |
| K1.8 | `rmGpuLocksRelease`: `u32(u32 flags, OBJGPU*)`; the module passes its OBJGPU | c:211, c:1191, c:1226; t:642 | LK:1936 / 1987 / 1941; `pDpcGpu` is used only at raised IRQL |
| K1.9 | `rmapiLockIsOwner`: `u8(void)`; optional | c:212, c:1216; t:643 | RA:754 / 754 / 812 (NvBool) |
| K1.10 | `rmGpuLockIsOwner`: `u8(void)`; optional | c:212, c:1216; t:644 | LK:2222 / 2273 / 2152 |
| K1.11 | `g_pSys` is a global `OBJSYS*`, dereferenced once | c:90, c:1276; t:650 | `core/system.c`:73 / 73 / 69 |
| K1.12 | `__nvoc_class_def_{OBJSYS,OBJGPU,MemoryManager}` (required), `_CeUtils`, `_Memory` (optional) are global data | c:91-95; t:651-656 | G/g_*_nvoc.c; in every ISF's `symbols`. `_Memory` is passed but unused |
| K1.13 | the pin anchor `nvUvmInterfaceSessionCreate` is a plain `EXPORT_SYMBOL` of nvidia.ko | c:280-316 | `kernel-open/nvidia/nv_uvm_interface.c`:219 / 218 / 219. The kernel side is §3 |
| K1.14 | the RM functions carry ENDBR64 under kernel IBT (raw indirect calls) | c:1254-1263 | `src/nvidia/Makefile`:156-186 adds `-fcf-protection=branch` when the assembler has it. The shipped binary was not inspected [A] |

### A.2 Kind 2: layouts and offsets compiled into the module

| # | assumption | tool | 570.133.07 | 580.178.04 | 550.163.01 |
|---|---|---|---|---|---|
| K2.1 | `TRANSFER_SURFACE`: pMemDesc 0, offset 8, pMapping 0x10, pMappingPriv 0x18; 32 B; the mapping fields zero on entry | c:238-245, c:1179-1185, c:1219-1224 | same (ISF 32 B; G/g_mem_mgr_nvoc.h:79-91) | same | **differs**: 16 B, {pMemDesc 0, offset 8}. cosmetic (§4) |
| K2.2 | `CEUTILS_MEMCOPY_PARAMS`, 96 B with callback fields at 0x38/0x40; the comment assumes only "the first six u64 fields" | c:214-236, c:1155-1165 | **differs**: 80 B, no callback fields; bSecureCopy 0x38, bEncrypt 0x39, authTagAddr 0x40, encryptIvAddr 0x48; 0x00–0x37 identical. cosmetic | same, field for field | **differs**: as at 570. cosmetic |
| K2.3 | the NVOC chase (`NVOC_OFF_*` 0, 0, 0, 4): obj+0 → +0 → pClassDef; size @0, classId @4, masked to 24 bits | c:397-438 | same: `__nvoc_rtti` at +0; `NVOC_RTTI.pClassDef` @0; the mask is harmless on a u32 | same: +0 is the {metadata, rtti} union; `NVOC_METADATA__X.rtti` inline at +0 | same: `__nvoc_rtti` at +0 |
| K2.4 | `MEMORY_DESCRIPTOR.pGpu` is field 0 | c:512-516, c:551, c:758 | same (ISF) | same | same |
| K2.5 | `Ram`: `fbTotalMemSizeMb` @8 = fb_size >> 20; `numFBRegions` @0x30; `fbRegion[]` @0x38 | c:801-813, c:891-907 | same (Ram at MemoryManager+0x670) | same (+0x820) | same (+0xb98) |
| K2.6 | `FB_REGION_DESCRIPTOR`: stride 40; base 0, limit 8, bRsvdRegion 0x18, bProtected 0x22 (the header comment says 48 B; the code's 40 is right) | c:801, c:815-831, c:969-979 | same | same | **differs**: no `bPreserveOnSuspend`; every offset read identical. cosmetic |
| K2.7 | at most 16 regions | c:173-177, c:903, c:946 | same (`MAX_FB_REGIONS` 16) | same | same |
| K2.8 | member scans bounded by `classInfo.size` ≤ 1 MiB | c:454, c:480, c:876 | same: OBJSYS 640, OBJGPUMGR 257,936, OBJGPU 16,824, MemoryManager 2,904 B | same: 632 / 258,456 / 19,440 / 3,344 | same: 648 / 256,144 / 15,976 / 4,216 |
| K2.9 | OBJGPU one level below OBJSYS; one `MemoryManager*` in OBJGPU, one `CeUtils*` in MemoryManager, the first class match taken | c:1265-1307, c:1336-1347, c:776-786 | same: `pMemoryManager` @0x1810, `pCeUtils` @0x2f0 | same: @0x1950, @0x498 | **differs**: `pCeUtils` @0x810 and `pCeUtilsSuspended` @0x818. **wrong** with `--try-tiers` while parked (§2.2) |
| K2.10 | `Memory.pMemDesc` within 1,024 B of `ref->pResource`, the first pointer there whose target begins with this `OBJGPU*` | c:616-626, c:676-696; t:859 | same: 0x148 (the RsResource base at PhysicalMemory+0x30) | same: 0x108 | same: 0x348, past the 512-byte diagnostic dump at c:704 (cosmetic) |

Other constants in the module that are not driver facts: `plausible_kptr` (`c:367-374`), `NVFBCE_MAX_CHUNK` 16 MiB
(`c:196`) and the `FBR_STRIDES` fallback list (`c:827`).

### A.3 Kind 3: values the tool fixes and passes down

| # | assumption | tool | 570.133.07 | 580.178.04 | 550.163.01 |
|---|---|---|---|---|---|
| V3.1 | `OFF_OBJGPU_MEMMGR` 0x1810 | t:220-221, t:842; used at c:1346 only without the class anchors | same | **differs**: 0x1950; 0x1810 is `pIOApertures[4]`. cosmetic (unused) | **differs**: 0x16b8; 0x1810 is a u32. cosmetic (unused) |
| V3.2 | `OFF_MEMMGR_CEUTILS` 0, overridable with `--off-memmgr-ceutils` | t:222, t:556-557, t:843; c:783-784 | same: unused, because the class scan wins whenever a class id is sent, and `t:662` always sends one | same | same |
| V3.3 | `OFF_RESREF_RESOURCE` 0x08 (`RsResourceRef.pResource`); no override | t:223, t:844; c:612, c:666 | same | same | same |
| V3.4 | `OFF_MEMORY_MEMDESC` 0 = auto-discover; an override is relative to `ref->pResource` | t:224, t:558-559, t:845; c:676-683 | same: the scan finds 0x148. The ISF's own numbers (0x168 in Memory, 0x178 in PhysicalMemory) would be refused as overrides (-EINVAL) | same (0x108) | same (0x348) |
| V3.5 | `--strict`: `OFF_MEMDESC_SIZE` 0x30, `OFF_MEMDESC_ADDRSP` 0x70 | t:511-512, t:846-847; c:570-586 | same | same | **differs**: Size 0x28, `_addressSpace` 0x68. **refused** (§2.3) |
| V3.6 | NVOC class-id fallbacks: OBJSYS 0x40e2c8, OBJGPU 0x7ef3cb, MemoryManager 0x22ad47, CeUtils 0x8b8bae (the comment adds OBJGPUMGR 0xcf1b25, Memory 0x4789f2, PhysicalMemory 0x5fccf2) | t:657-662; c:97-103 | same | same | same |
| V3.7 | `RMAPI_LOCK_FLAGS_WRITE` 0 (default), `_READ` 1<<1 (`--lock-read`) | t:213-214, t:850 | same (`inc/kernel/rmapi/rmapi.h`:66-67) | same | same (:65-66) |
| V3.8 | `GPUS_LOCK_FLAGS_NONE` 0 | t:215, t:851 | same (`inc/kernel/core/locks.h`:106) | same | same |
| V3.9 | `RM_LOCK_MODULES_MEM` 0, "cosmetic (tracing only)" | t:216, t:852 | **differs**: 0x2000. **wrong** with `--lock-read` (§2.1) | **differs**, as at 570 | **differs**, as at 570 |
| V3.10 | `TRANSFER_FLAGS_PREFER_CE` 1<<6 | t:217, t:853 | same (G/g_mem_mgr_nvoc.h:110) | same (:128) | same (:93) |
| V3.11 | `ADDR_FBMEM` 2 | t:218, t:848 | same (G/g_mem_desc_nvoc.h:114) | same | same (:90) |
| V3.12 | CE flags 0 = synchronous, not pipelined | c:1163 | same (`ctrl/ctrl0050.h`:95, :170) | same | same |
| V3.13 | `NV_IOCTL_MAGIC` 'F', `NV_IOCTL_BASE` 200 | t:78-79 | same (`kernel-open/common/inc/nv-ioctl-numbers.h`:29-30) | same | same |
| V3.14 | `NV_ESC_CARD_INFO` +0, `_REGISTER_FD` +1, `_ATTACH_GPUS_TO_FD` +12 | t:80-82 | same | same | same |
| V3.15 | `NV_ESC_RM_FREE` 0x29, `NV_ESC_RM_ALLOC` 0x2B | t:91-92 | same (`arch/nvalloc/unix/include/nv_escape.h`:29, :31) | same | same |
| V3.16 | `RM_ALLOC_MEMORY` 0x27, `RM_MAP_MEMORY` 0x4E (unused); `RM_UNMAP_MEMORY` 0x4F (dead branch) | t:99-101, t:1496 | same | same | same |
| V3.17 | classes: NV01_ROOT 0, NV01_DEVICE_0 0x80, NV20_SUBDEVICE_0 0x2080, NV01_MEMORY_LOCAL_PHYSICAL 0xC2 (privileged alloc) | t:93-96, t:720-729 | same (RL:480) | same (RL:506) | same (RL:450) |
| V3.18 | NV01_MEMORY_SYSTEM 0x3E (unused); NV01_MEMORY_SYSTEM_OS_DESCRIPTOR 0x71 (`--try-tiers`) | t:97-98, t:819 | same | same | same |
| V3.19 | `NVOS21_PARAMETERS` 32 B: pAllocParms 0x10, paramsSize 0x18, status 0x1c | t:120, t:283-296 | same (ESC:379-380 accepts it) | same | same |
| V3.20 | `NVOS00_PARAMETERS` 16 B | t:121, t:297-299 | same | same | same |
| V3.21 | NV01_ROOT params 120 B (`NV0000_ALLOC_PARAMETERS`) | t:717-720 | same (RM reads 4 B) | same | **differs**: 108 B. cosmetic (§4) |
| V3.22 | device params 56 B zero; subdevice params a zero NvU32 | t:721-724 | same | same | same |
| V3.23 | physmem params 24 B {memSize out, format, pageSize}; KIND_PITCH 0; 2 MiB pages | t:117-118, t:122, t:726-731 | same (`mem_mgr/phys_mem.c`:90, :100, :170) | same | same (:91, :101, :183) |
| V3.24 | `NV_OS_DESC_MEMORY_ALLOCATION_PARAMS` 40 B; IMAGE; PCI, NONCONTIGUOUS, CACHED; OS_FILE_HANDLE 4 | t:154-161, t:190-195, t:805-820 | same (NVOS:1105-1124) | same | same |
| V3.25 | NVOS02 flag fields and sizes (48 / 56 B); unused | t:102-132 | same | same | same |
| V3.26 | `NV_MEMORY_ALLOCATION_PARAMS` 128 B; unused | t:136-145 | same | same | same |
| V3.27 | NVOS33 48 / 56 B (unused); NVOS34 32 B (dead branch) | t:196-200, t:1493 | same | same | same |
| V3.28 | `nv_ioctl_card_info_t` 72 B, `nv_pci_info_t` 12 B | t:201-204, t:686-695 | same (`kernel-open/common/inc/nv-ioctl.h`:30-66) | same | same |
| V3.29 | ATTACH_GPUS_TO_FD: an NvU32 gpu_id[] of n*4 bytes, once per fd | t:690-698 | same (`kernel-open/nvidia/nv.c`:2487) | same | same |
| V3.30 | `nv_register_fd_t` {int ctl_fd} | t:90, t:701-703 | same | same | same |
| V3.31 | caller-chosen client handle 0xCE100000, children +1…+4 | t:243, t:716, t:734 | same (RS_COMPATABILITY_MODE=1 allows it; outside RM's handle ranges) | same | same |

Overrides and the values they set (all in `nvfbce_test.c`):
- `--strict` (t:511) sets the two fixed memdesc offsets, which cannot be given per tag (V3.5).
- `--off-memory-memdesc` (t:558) sets V3.4, and `--off-memmgr-ceutils` (t:556) sets V3.2, which has no effect.
- `--objgpu` (t:551) is used only if `g_pSys` discovery fails, and is class-checked (c:1309-1318).
- `--lock-read` (t:513) selects V3.7 / V3.9.
- `--tier` and `--try-tiers` (t:527, t:514) select the route; `--try-tiers` uses V3.18 and V3.24.
- `--chunk` (t:552) is at most 16 MiB and a multiple of 4096.

No override exists for:
- `OFF_OBJGPU_MEMMGR` and `OFF_RESREF_RESOURCE`;
- `ADDR_FBMEM`, `TRANSFER_FLAGS_PREFER_CE`, `GPUS_LOCK_FLAGS_NONE` and `RM_LOCK_MODULES_MEM`;
- the class ids, escape numbers and RM classes;
- the handle base, the 1,024-byte scan and the physmem format and page size;
- the kallsyms names.

The other options carry no driver assumption: `--start`, `--length`, `--exclude`, `--usable-limit`,
`--exclude-reserved`, `--force-unbounded`, `--scan-boundary`, `--scan-step`, `--probe`, `--probe-len`, `--bench` and
`-o`.

How the tool bounds a dump [D]:
- When no region is marked protected, as on 570, it refuses to dump unless `--length` or `--exclude` gives a bound
  (`t:1095-1170`). A session would pass its bound that way [A].
- `--force-unbounded` dumps with no bound (`t:575`).
- `--scan-boundary` probes upward until the first read faults, by design (`t:566-570`).

The box's VRAM rules exclude both of those two.

### A.4 Kind 4: behaviour the comments claim

| # | claim | tool | 570.133.07 | 580.178.04 | 550.163.01 |
|---|---|---|---|---|---|
| B4.1 | NV_CE_UTILS (0x50) registration needs `RMCFG_CLASS_NV_CE_UTILS && (DEBUG \|\| DEVELOP)` | c:11-14 | same (RL:1912) | same (RL:2242) | same (RL:1582) |
| B4.2 | `ce_utils.c` is always compiled | c:17 | same (`srcs.mk`:597) | same (:630) | same (:565) |
| B4.3 | `mem_mgr.c` creates the global CeUtils, `objCreate(&pMemoryManager->pCeUtils, …)` | c:18-20 | same (MM:3986) | same (MM:4155) | same (MM:3764) |
| B4.4 | the scrubber uses that instance | c:19 | **differs**: it creates its own (`mem_scrub.c`:180) | **differs** (:181) | **differs** (:176) |
| B4.5 | `memmgrMemRead` takes CE iff PREFER_CE and a CeUtils, else BAR, still NV_OK | c:21-26, c:40-44; t:14-16 | same (MU:56-116; CE also needs a non-compressible kind or `bUseVasForCeCopy`) | same (adds "not paused") | same (no kind test) |
| B4.6 | one contiguous staging buffer of the request's size, so a large read fails with NO_MEMORY | c:189-196, c:73-75; t:609-610 | **differs**: a failed read is retried in 1 MiB blocks (MU:1255); the buffer cached (MU:155, §8) | **differs** (MU:1265); cached (MU:165) | same: no retry; the buffer **uncached** (MU:143, §8) |
| B4.7 | the staging allocation takes no RM lock, so holding the locks cannot deadlock | c:31-32 | same [D/A] (MU:134-180) | same | same |
| B4.8 | "`spdm_gh100.c:1451`, a caller of `memmgrMemRead`, asserts both locks" | c:28-31, c:1196-1197 | **absent**: the file has 1,388 lines; its caller (:913) asserts nothing | **absent as cited**: the caller is at :918; the assertion is at :1424, in another function | **absent** (1,377 lines; caller at :910) |
| B4.9 | `memmgrCheckSurfaceBounds` checks every memmgr transfer | c:113-115, c:534, c:739-740 | same (MU:119; called at :570-571, :697) | same | same |
| B4.10 | tier 1 bypasses RM's bounds check, so the module's is the only guard | c:1106-1107, c:1497-1500 | **differs**: `ceutilsMemcopy_IMPL` checks both descriptors (CU:598-612) | **differs** (CU:723-737) | **differs** (CU:597-611) |
| B4.11 | flags 0 waits for the copy (cites `ce_utils.c:803`) | c:218-220, c:1105, c:1163 | same (CU:668; the wait at :676) | same (CU:802; also returns BUSY_RETRY while paused, after which the module falls back) | same (CU:667) |
| B4.12 | the quoted header: OBJSYS begins with the {metadata, rtti} union | c:379-390 | **differs**: `__nvoc_rtti` alone (G/g_system_nvoc.h:409) | same (:419-421) | **differs** (:371) |
| B4.13 | the handle → memdesc route is the one `ceutilsapiCtrlCmdMemcopy_IMPL` takes | c:633-640 | same (CU:811ff) | same (CU:995) | same (CU:810) |
| B4.14 | suspend/resume destroys and recreates the global CeUtils | c:771-775, c:1146-1151 | same (MM:791) | same (MM:910) | **differs**: parked, not destroyed (MM:683, :3786). cosmetic; the hazard is §2.2 |
| B4.15 | "`mem_mgr_gsp_client.c:78` sets `fbUsableMemSize` = 0" | c:788-800 | **differs**: zeroed at :79, then summed back at :104 | **differs** (same lines) | **differs** (:79, :102) |
| B4.16 | RM skips the global CeUtils on MIG, SLI, vGPU, CC and non-silicon | t:900-905 | same (MM:384-413) | same (MM:481-518) | same (MM:356-388) |
| B4.17 | `memmgrMemRead` reads `pCeUtils` "under its own locking" | c:1556-1559 | **differs**: no lock of its own (MU:89) | **differs** (MU:93) | **differs** (MU:81) |
| B4.18 | the API lock first, then the GPU locks; release in reverse | c:1137-1144, c:1203-1214 | same (RA:566 asserts it) | same (RA:566) | same (RA:626) |
| B4.19 | fd plumbing: REGISTER_FD sets `ctl_nvfp`; an fd is registered or refcounted, not both | t:83-89, t:125-131, t:228-241 | same (ESC:904, :739-745) | same (ESC:923) | same (ESC:950) |
| B4.20 | `osmemdesc.c`: VIRTUAL_ADDRESS is not supported; OS_FILE_HANDLE imports a dma-buf | t:163-169, t:751-754 | same (`arch/nvalloc/unix/src/osmemdesc.c`:136, :156-159) | same | same |
| B4.21 | "`os_desc_mem.c:138`: FILE_HANDLE descriptors get a user CPU mapping" | t:169-175 | **absent** | same (`mem_mgr/os_desc_mem.c`:168-172) | **absent** |
| B4.22 | the physmem descriptor covers the FB; `memSize` is its Size; offset = physical address | c:736-742; t:3, t:412-421 | same for the source (`phys_mem.c`:90, :170); offset = physical needs `heapBase` 0, a runtime value (§6) | same | same (:91, :183) |
| B4.23 | the PITCH kind routes to CE | t:727 | same (pitch is not compressible, MU:89-99) | same | same (no kind test) |
