/* SPDX-License-Identifier: GPL-2.0 */
/*
 * nvf_rmread_uapi.h -- the interface between nvf-rmread (the tool) and nvf_rmread.ko (Stage 4 PR 4-2b-2).
 *
 * One header for the module, the tool and the test harness, so the halves cannot disagree on a struct: the ioctl
 * numbers encode each struct's size, and SETUP carries NVF_RMREAD_UAPI as well.
 *
 * The module compiles in no RM layout and no RM value. Every offset, size and constant it uses is in struct
 * nvf_rmread_layout, which the tool fills from the layout file nvforensics/rm/rmread_layout.py writes from a
 * profile's ISF and generated tables. What it does compile in is its interface with RM: the names of the RM
 * functions and objects it uses (below) and the signatures it calls the functions with, which were read from source
 * at the audited tags (docs/AUDIT_2026-10-26_NVFBCE.md §5; the layout writer refuses any other tag). Every address
 * is resolved by the tool from /proc/kallsyms and checked by the module to be that symbol, inside nvidia.ko.
 */
#ifndef NVF_RMREAD_UAPI_H
#define NVF_RMREAD_UAPI_H

#include <linux/types.h>              /* __u8 .. __u64, in the kernel and in userspace (linux-libc-dev) */
#include <linux/ioctl.h>

#define NVF_RMREAD_UAPI          2
#define NVF_RMREAD_MAGIC         'R'
#define NVF_RMREAD_MAX_REGIONS   32      /* slots for RM's FB region table (MemoryManager.Ram.fbRegion) */
#define NVF_RMREAD_MAX_GPUS      32      /* slots for OBJGPUMGR.gpuHandleIDList */
#define NVF_RMREAD_MAX_TS        64      /* bytes for memmgrMemRead's TRANSFER_SURFACE */
#define NVF_RMREAD_MAX_CHUNK     (16u << 20)   /* the largest read the module takes */
/* the tool's default read: RM's own MEMORY_COPY_BLOCK_SIZE (mem_utils.c at 550/570/580). RM stages a read in one
   physically contiguous sysmem buffer of its size; a larger one fails its allocation (past the buddy allocator's
   largest order without an IOMMU) and at 570/580 RM then retries in blocks of this size, logging the failure */
#define NVF_RMREAD_DEFAULT_CHUNK (1u << 20)
#define NVF_RMREAD_MAX_OFFSET    (1u << 20)    /* no layout offset into an object reaches past 1 MiB */
#define NVF_RMREAD_MAX_OBJECT    (1u << 20)    /* no object the chase follows is larger (its classInfo.size) */
#define NVF_RMREAD_DEVICE        "nvf_rmread"  /* /dev/nvf_rmread, mode 0600 */
#define NVF_RMREAD_WHY_LEN       256     /* a refusal's reason, returned with SETUP and READ */

/* the classes the module identifies by their RTTI, in the order of the class arrays below */
enum nvf_class { NVF_OBJSYS, NVF_OBJGPUMGR, NVF_OBJGPU, NVF_MEMMGR, NVF_CEUTILS, NVF_PHYSMEM, NVF_NCLASS };
#define NVF_RMREAD_CLASS_NAMES { "OBJSYS", "OBJGPUMGR", "OBJGPU", "MemoryManager", "CeUtils", "PhysicalMemory" }

/* the RM functions the module calls, in the order of setup.fn[] */
enum nvf_fn {
	NVF_FN_MEMREAD,         /* NV_STATUS memmgrMemRead_IMPL(MemoryManager *, TRANSFER_SURFACE *, void *, NvU64, NvU32) */
	NVF_FN_GETREF,          /* NV_STATUS serverutilGetResourceRef(NvHandle, NvHandle, RsResourceRef **) */
	NVF_FN_APILOCK_ACQ,     /* NV_STATUS rmapiLockAcquire(NvU32 flags, NvU32 module) */
	NVF_FN_APILOCK_REL,     /* void rmapiLockRelease(void) */
	NVF_FN_APILOCK_OWNER,   /* NvBool rmapiLockIsOwner(void) */
	NVF_FN_GPULOCK_ACQ,     /* NV_STATUS rmGpuLocksAcquire(NvU32 flags, NvU32 module) */
	NVF_FN_GPULOCK_REL,     /* NvU32 rmGpuLocksRelease(NvU32 flags, OBJGPU *pDpcGpu) */
	NVF_FN_GPULOCK_OWNER,   /* NvBool rmGpuLockIsOwner(void) */
	NVF_NFN
};
#define NVF_RMREAD_FN_NAMES { "memmgrMemRead_IMPL", "serverutilGetResourceRef", "rmapiLockAcquire", \
	"rmapiLockRelease", "rmapiLockIsOwner", "rmGpuLocksAcquire", "rmGpuLocksRelease", "rmGpuLockIsOwner" }
#define NVF_RMREAD_SYS_NAME      "g_pSys"
#define NVF_RMREAD_CLASSDEF_PREFIX "__nvoc_class_def_"
#define NVF_RMREAD_OWNER         "nvidia"      /* the module that owns /dev/nvidiactl's file operations */
/* the tags whose RM calls were read from source (docs/AUDIT_2026-10-26_NVFBCE.md §5); the layout writer's AUDITED */
#define NVF_RMREAD_AUDITED_TAGS  { "550.163.01", "570.133.07", "580.178.04", "595.71.05" }

/* every RM layout and value the module uses; the layout file's key for each is in its comment */
struct nvf_rmread_layout {
	__u64 contig_mask;              /* const.MEMDESC_FLAGS_PHYSICALLY_CONTIGUOUS (1 << the tag's bit) */
	__u32 rtti[NVF_NCLASS];         /* nvoc.rtti.<C>: <C>.__nvoc_rtti, the object's own RTTI pointer */
	__u32 rtti_rsresource;          /* nvoc.rtti.RsResource: the RTTI pointer in a RsResource part, whose offset
	                                   leads from RsResourceRef.pResource to the object (NVOC's dynamic cast) */
	__u32 rtti_classdef;            /* nvoc.rtti_classdef: NVOC_RTTI.pClassDef */
	__u32 rtti_offset;              /* nvoc.rtti_offset: NVOC_RTTI.offset (u32: the part's offset in the object) */
	__u32 classdef_classinfo;       /* nvoc.classdef_classinfo: NVOC_CLASS_DEF.classInfo */
	__u32 classinfo_size;           /* nvoc.classinfo_size: NVOC_CLASS_INFO.size (u32) */
	__u32 classinfo_classid;        /* nvoc.classinfo_classid: the u32 that holds NVOC_CLASS_INFO.classId */
	__u32 classid_shift;            /* nvoc.classid_shift, nvoc.classid_bits: classId's bits in that u32 */
	__u32 classid_bits;
	__u32 classid[NVF_NCLASS];      /* classid.<C>: the tag's tables, compared with each class def's */
	__u32 objsys_pgpumgr;           /* objsys.pGpuMgr */
	__u32 objgpumgr_list;           /* objgpumgr.gpuHandleIDList */
	__u32 objgpumgr_list_count;     /* objgpumgr.gpuHandleIDList.count */
	__u32 objgpumgr_num;            /* objgpumgr.numGpuHandles (u32) */
	__u32 gpu_handle_id_size;       /* gpu_handle_id.size */
	__u32 gpu_handle_id_pgpu;       /* gpu_handle_id.pGpu */
	__u32 objgpu_pmemorymanager;    /* objgpu.pMemoryManager (by its route) */
	__u32 objgpu_gpuid;             /* objgpu.gpuId: allocation must belong to the selected card */
	__u32 memmgr_pceutils;          /* memmgr.pCeUtils */
	__u32 memmgr_fbtotalmemsizemb;  /* memmgr.Ram.fbTotalMemSizeMb (u64) */
	__u32 memmgr_numfbregions;      /* memmgr.Ram.numFBRegions (u32) */
	__u32 memmgr_fbregion;          /* memmgr.Ram.fbRegion */
	__u32 memmgr_fbregion_count;    /* memmgr.Ram.fbRegion.count */
	__u32 fbregion_size;            /* fb_region.size: FB_REGION_DESCRIPTOR */
	__u32 fbregion_base;            /* fb_region.base (u64) */
	__u32 fbregion_limit;           /* fb_region.limit (u64, inclusive) */
	__u32 fbregion_rsvd;            /* fb_region.bRsvdRegion (u8) */
	__u32 fbregion_protected;       /* fb_region.bProtected (u8) */
	__u32 resref_presource;         /* resref.pResource: RsResourceRef -> the resource's RsResource part */
	__u32 physmem_rsresource;       /* physmem.RsResource: that part's offset in a PhysicalMemory */
	__u32 physmem_pmemdesc;         /* physmem.pMemDesc: Memory.pMemDesc's offset in a PhysicalMemory */
	__u32 memdesc_pgpu;             /* memdesc.pGpu */
	__u32 memdesc_size;             /* memdesc.Size (u64) */
	__u32 memdesc_addrspace;        /* memdesc._addressSpace (u32) */
	__u32 memdesc_flags;            /* memdesc._flags (u64) */
	__u32 memdesc_pteadjust;        /* memdesc.PteAdjust (u32) */
	__u32 memdesc_ptearray;         /* memdesc._pteArray (u64 entries; [0] of a contiguous descriptor) */
	__u32 ts_size;                  /* transfer_surface.size */
	__u32 ts_pmemdesc;              /* transfer_surface.pMemDesc */
	__u32 ts_offset;                /* transfer_surface.offset (u64) */
	__u32 addr_fbmem;               /* const.ADDR_FBMEM */
	__u32 rmapi_lock_flags_write;   /* const.RMAPI_LOCK_FLAGS_WRITE */
	__u32 gpus_lock_flags_none;     /* const.GPUS_LOCK_FLAGS_NONE */
	__u32 rm_lock_modules_mem;      /* const.RM_LOCK_MODULES_MEM */
	__u32 transfer_flags_prefer_ce; /* const.TRANSFER_FLAGS_PREFER_CE */
};

struct nvf_rmread_setup {
	__u32 uapi;                     /* NVF_RMREAD_UAPI */
	__s32 nvidiactl_fd;             /* the tool's open /dev/nvidiactl: names nvidia.ko and pins it while configured */
	__u32 hClient, hMemory;         /* the tool's client and its NV01_MEMORY_LOCAL_PHYSICAL */
	__u32 gpu_id;                   /* CARD_INFO GPU id selected by the tool; checked under RM locks */
	__u32 _pad;
	__u64 fn[NVF_NFN];              /* RM's functions (enum nvf_fn), from /proc/kallsyms */
	__u64 g_pSys;                   /* &g_pSys */
	__u64 classdef[NVF_NCLASS];     /* &__nvoc_class_def_<C> */
	__u64 fb_size;                  /* RM's memSize for the allocation */
	__u64 read_end;                 /* physical, exclusive: the module refuses any read that reaches past it */
	struct nvf_rmread_layout l;
	char why[NVF_RMREAD_WHY_LEN];   /* [out] why SETUP refused ("" when it did not) */
};

struct nvf_rmread_info {
	__u64 objsys, gpumgr, objgpu, memmgr, ceutils, physmem, memdesc;   /* what SETUP found (kernel addresses) */
	__u64 fb_size;                  /* the descriptor's Size (= RM's memSize) */
	__u64 desc_base;                /* the descriptor's physical start: _pteArray[0] + PteAdjust (heapBase) */
	__u64 read_end;
	__u64 fb_total_mb;              /* MemoryManager.Ram.fbTotalMemSizeMb */
	__u32 ngpus;                    /* OBJGPUMGR.numGpuHandles */
	__u32 nregions;                 /* MemoryManager.Ram.numFBRegions */
	__u64 region_base[NVF_RMREAD_MAX_REGIONS];
	__u64 region_limit[NVF_RMREAD_MAX_REGIONS];   /* inclusive */
	__u8 region_rsvd[NVF_RMREAD_MAX_REGIONS];
	__u8 region_protected[NVF_RMREAD_MAX_REGIONS];
	__u32 ibt;                      /* 1: kernel IBT on (every RM function's entry was checked for ENDBR64) */
	__u32 gpu_id;                   /* OBJGPU.gpuId, verified against SETUP's requested card */
	char owner[56];                 /* the module that owns /dev/nvidiactl */
};

struct nvf_rmread_read {
	__u64 phys;                     /* framebuffer physical address */
	__u64 size;                     /* bytes, at most NVF_RMREAD_MAX_CHUNK */
	__u64 buf;                      /* user destination */
	__u32 rm_status;                /* [out] NV_STATUS of memmgrMemRead (0: NV_OK); NVF_RMREAD_NOT_CALLED when the
	                                   module refused the read before calling RM */
	__u32 _pad;
	char why[NVF_RMREAD_WHY_LEN];   /* [out] why the read was refused or failed ("" when it was not) */
};
#define NVF_RMREAD_NOT_CALLED    0xffffffffu

#define NVF_RMREAD_IOC_SETUP _IOWR(NVF_RMREAD_MAGIC, 1, struct nvf_rmread_setup)
#define NVF_RMREAD_IOC_INFO  _IOR(NVF_RMREAD_MAGIC, 2, struct nvf_rmread_info)
#define NVF_RMREAD_IOC_READ  _IOWR(NVF_RMREAD_MAGIC, 3, struct nvf_rmread_read)

#endif
