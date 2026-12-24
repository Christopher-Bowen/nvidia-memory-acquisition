/* SPDX-License-Identifier: GPL-2.0 */
/*
 * nvf_rmread_chase.h -- what nvf_rmread.ko checks before it lets RM read the framebuffer (Stage 4 PR 4-2b-2).
 *
 * Plain C over a reader callback, so the same code runs in two places: the module reads kernel memory with
 * copy_from_kernel_nofault(), and the test harness (nvf_rmread_harness.c) reads a synthetic image the suite lays out
 * with a real ISF. The suite therefore runs the module's own checks with no GPU and no kernel.
 *
 *   nvf_layout_check()  the layout the tool handed over: every offset under NVF_RMREAD_MAX_OFFSET, every count within
 *                       the module's slots, every member inside its struct, the class-id field inside its u32
 *   nvf_chase()         g_pSys -> OBJSYS -> OBJGPUMGR -> the GPU list; the tool's RsResourceRef -> its PhysicalMemory
 *                       -> the framebuffer descriptor, whose pGpu must be one of those GPUs; that OBJGPU's
 *                       MemoryManager, its CeUtils and its FB region table. Every object is identified by its own
 *                       RTTI (pClassDef = the class def kallsyms names, offset 0, classId = the tag's table) and
 *                       every member read lies inside the object's classInfo.size. The PhysicalMemory is found from
 *                       its RsResource part as NVOC's dynamic cast finds an object: by the part's RTTI offset.
 *   nvf_setup_check()   the session's end lies inside the descriptor
 *   nvf_read_check()    one read: inside [desc_base, read_end) and the descriptor, clear of every protected region
 *   nvf_same()          a chase made before a read found what SETUP found
 *
 * Every refusal returns a negative errno and writes its reason into `why` (NVF_WHY_LEN bytes).
 */
#ifndef NVF_RMREAD_CHASE_H
#define NVF_RMREAD_CHASE_H

#ifdef __KERNEL__
#include <linux/kernel.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/stdarg.h>
#else
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#endif
#include "nvf_rmread_uapi.h"
#include "nvf_rmread_ram.h"

#define NVF_WHY_LEN NVF_RMREAD_WHY_LEN
#define NVF_X(v) ((unsigned long long)(v))

struct nvf_chase_mem {
	int (*read)(void *ctx, __u64 addr, void *dst, __u32 len);   /* 0; nonzero when [addr, addr + len) does not read */
	/* 0 when [addr, addr + len) lies in nvidia.ko's own memory: an RTTI (or 575+ metadata block) is static data of
	   the module, so a pointer to anything else is read through no further (it could name I/O memory) */
	int (*in_module)(void *ctx, __u64 addr, __u32 len);
	int (*in_ram)(void *ctx, __u64 addr, __u32 len); /* ordinary RAM, checked before object bytes are read */
	void *ctx;
	int (*read_ram)(void *ctx, __u64 addr, void *dst, __u32 len); /* copy through checked RAM pages */
};

struct nvf_chase_in {
	const struct nvf_rmread_layout *l;
	__u64 g_pSys;                           /* &g_pSys */
	__u64 classdef[NVF_NCLASS];             /* &__nvoc_class_def_<C> */
	__u64 resref;                           /* the RsResourceRef of the tool's hMemory (serverutilGetResourceRef) */
	__u64 fb_size;                          /* RM's memSize for it */
	__u32 gpu_id;                           /* expected CARD_INFO id */
};

struct nvf_chase_out {
	__u64 objsys, gpumgr, objgpu, memmgr, ceutils, physmem, memdesc;
	__u64 fb_size, desc_base, fb_total_mb;
	__u32 ngpus, nregions, gpu_id;
	__u64 region_base[NVF_RMREAD_MAX_REGIONS], region_limit[NVF_RMREAD_MAX_REGIONS];
	__u8 region_rsvd[NVF_RMREAD_MAX_REGIONS], region_protected[NVF_RMREAD_MAX_REGIONS];
};

static const char *const nvf_class_name[NVF_NCLASS] = NVF_RMREAD_CLASS_NAMES;

static int nvf_fail(char *why, int err, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static int nvf_fail(char *why, int err, const char *fmt, ...)
{
	va_list ap;

	if (why) {
		va_start(ap, fmt);
		vsnprintf(why, NVF_WHY_LEN, fmt, ap);
		va_end(ap);
	}
	return err;
}

static int nvf_rd(const struct nvf_chase_mem *m, __u64 a, void *d, __u32 n)
{
	if (a == 0 || a + n < a)
		return -EFAULT;
	return m->read(m->ctx, a, d, n) ? -EFAULT : 0;
}

/* Dynamic objects may be kmalloc or vmalloc allocations. Check both the base
 * and the exact member range before the first access; offset addition cannot wrap. */
static int nvf_objrd(const struct nvf_chase_mem *m, __u64 obj, __u32 off, void *d, __u32 n)
{
	if (!obj || obj + off < obj || !n || obj + off + n - 1 < obj + off || !m->in_ram || !m->read_ram ||
		m->in_ram(m->ctx, obj, 1) || m->in_ram(m->ctx, obj + off, n))
		return -EFAULT;
	return m->read_ram(m->ctx, obj + off, d, n) ? -EFAULT : 0;
}

/* a member of an object `size` bytes long: refused unless [off, off + n) lies inside it */
static int nvf_member(const struct nvf_chase_mem *m, __u64 obj, __u32 size, __u32 off, void *d, __u32 n,
		      const char *what, char *why)
{
	if ((__u64)off + n > size)
		return nvf_fail(why, -ERANGE, "%s at +%#x lies past the object's classInfo.size %#x", what, off, size);
	if (nvf_objrd(m, obj, off, d, n))
		return nvf_fail(why, -EFAULT, "%s at %#llx does not read", what, NVF_X(obj + off));
	return 0;
}

/* the bytes of an NVOC_RTTI the chase reads */
static __u32 nvf_rtti_len(const struct nvf_rmread_layout *l)
{
	__u32 a = l->rtti_classdef + 8, b = l->rtti_offset + 4;

	return a > b ? a : b;
}

/*
 * `obj` is an object of class `cls`: its own RTTI pointer leads to an NVOC_RTTI whose pClassDef is the class def
 * kallsyms names for `cls` and whose offset is 0; that class def's classId is the tag's. *size: classInfo.size, the
 * bound of every member read of the object.
 */
static int nvf_nvoc(const struct nvf_chase_mem *m, const struct nvf_chase_in *in, int cls, __u64 obj,
		    __u32 *size, char *why)
{
	const struct nvf_rmread_layout *l = in->l;
	const char *c = nvf_class_name[cls];
	__u64 rtti = 0, cdef = 0, info;
	__u32 off = 0, sz = 0, word = 0, id, mask;

	if (obj == 0)
		return nvf_fail(why, -ENOENT, "%s: a NULL pointer where the object should be", c);
	if (nvf_objrd(m, obj, l->rtti[cls], &rtti, 8))
		return nvf_fail(why, -EFAULT, "%s at %#llx: its RTTI pointer does not read", c, NVF_X(obj));
	if (m->in_module(m->ctx, rtti, nvf_rtti_len(l)))
		return nvf_fail(why, -ENOENT, "%s at %#llx: its RTTI pointer %#llx is not in nvidia.ko", c, NVF_X(obj),
				NVF_X(rtti));
	if (nvf_rd(m, rtti + l->rtti_classdef, &cdef, 8))
		return nvf_fail(why, -EFAULT, "%s at %#llx: its RTTI at %#llx does not read", c, NVF_X(obj), NVF_X(rtti));
	if (cdef != in->classdef[cls])
		return nvf_fail(why, -ENOENT, "%s at %#llx: its RTTI names class def %#llx, not %s%s at %#llx", c,
				NVF_X(obj), NVF_X(cdef), NVF_RMREAD_CLASSDEF_PREFIX, c, NVF_X(in->classdef[cls]));
	if (nvf_rd(m, rtti + l->rtti_offset, &off, 4))
		return nvf_fail(why, -EFAULT, "%s at %#llx: NVOC_RTTI.offset does not read", c, NVF_X(obj));
	if (off != 0)
		return nvf_fail(why, -ENOENT, "%s at %#llx: its RTTI offset is %#x: a base part, not the object", c,
				NVF_X(obj), off);
	info = cdef + l->classdef_classinfo;
	if (nvf_rd(m, info + l->classinfo_size, &sz, 4) || nvf_rd(m, info + l->classinfo_classid, &word, 4))
		return nvf_fail(why, -EFAULT, "%s: the class def's classInfo does not read", c);
	mask = l->classid_bits >= 32 ? 0xffffffffu : ((1u << l->classid_bits) - 1);
	id = (word >> l->classid_shift) & mask;
	if (id != l->classid[cls])
		return nvf_fail(why, -ENOENT, "%s: the class def's classId is %#x, the tables' %#x", c, id, l->classid[cls]);
	if (sz == 0 || sz > NVF_RMREAD_MAX_OBJECT)
		return nvf_fail(why, -ERANGE, "%s: classInfo.size %#x is not a size the reader takes", c, sz);
	*size = sz;
	return 0;
}

static int nvf_layout_check(const struct nvf_rmread_layout *l, char *why)
{
	const __u64 M = NVF_RMREAD_MAX_OFFSET;
	int c;

	for (c = 0; c < NVF_NCLASS; c++)
		if (l->rtti[c] + 8ull > M)
			return nvf_fail(why, -EINVAL, "layout: nvoc.rtti of %s %#x", nvf_class_name[c], l->rtti[c]);
	if (l->rtti_rsresource + 8ull > M)
		return nvf_fail(why, -EINVAL, "layout: nvoc.rtti.RsResource %#x", l->rtti_rsresource);
	if (l->rtti_classdef + 8ull > M || l->rtti_offset + 4ull > M ||
	    (__u64)l->classdef_classinfo + l->classinfo_size + 4 > M ||
	    (__u64)l->classdef_classinfo + l->classinfo_classid + 4 > M)
		return nvf_fail(why, -EINVAL, "layout: an NVOC offset past %#llx", NVF_X(M));
	if (l->classid_bits == 0 || l->classid_bits > 32 || l->classid_shift + l->classid_bits > 32)
		return nvf_fail(why, -EINVAL, "layout: classId bits %u at %u do not fit a u32", l->classid_bits,
				l->classid_shift);
	if (l->objgpumgr_list_count == 0 || l->objgpumgr_list_count > NVF_RMREAD_MAX_GPUS)
		return nvf_fail(why, -EINVAL, "layout: gpuHandleIDList holds %u (the module has %u slots)",
				l->objgpumgr_list_count, NVF_RMREAD_MAX_GPUS);
	if (l->gpu_handle_id_pgpu + 8ull > l->gpu_handle_id_size)
		return nvf_fail(why, -EINVAL, "layout: GPU_HANDLE_ID.pGpu %#x past its size %#x", l->gpu_handle_id_pgpu,
				l->gpu_handle_id_size);
	if (l->memmgr_fbregion_count == 0 || l->memmgr_fbregion_count > NVF_RMREAD_MAX_REGIONS)
		return nvf_fail(why, -EINVAL, "layout: fbRegion holds %u (the module has %u slots)",
				l->memmgr_fbregion_count, NVF_RMREAD_MAX_REGIONS);
	if (l->fbregion_base + 8ull > l->fbregion_size || l->fbregion_limit + 8ull > l->fbregion_size ||
	    l->fbregion_rsvd + 1ull > l->fbregion_size || l->fbregion_protected + 1ull > l->fbregion_size)
		return nvf_fail(why, -EINVAL, "layout: an FB_REGION_DESCRIPTOR member past its size %#x",
				l->fbregion_size);
	if (l->ts_size > NVF_RMREAD_MAX_TS || l->ts_pmemdesc + 8ull > l->ts_size || l->ts_offset + 8ull > l->ts_size)
		return nvf_fail(why, -EINVAL, "layout: TRANSFER_SURFACE %#x (pMemDesc +%#x, offset +%#x; buffer %u)",
				l->ts_size, l->ts_pmemdesc, l->ts_offset, NVF_RMREAD_MAX_TS);
	if (l->objsys_pgpumgr + 8ull > M || l->objgpumgr_num + 4ull > M ||
	    l->objgpumgr_list + (__u64)l->objgpumgr_list_count * l->gpu_handle_id_size > M ||
	    l->objgpu_pmemorymanager + 8ull > M || l->objgpu_gpuid + 4ull > M || l->memmgr_pceutils + 8ull > M ||
	    l->memmgr_fbtotalmemsizemb + 8ull > M || l->memmgr_numfbregions + 4ull > M ||
	    l->memmgr_fbregion + (__u64)l->memmgr_fbregion_count * l->fbregion_size > M ||
	    l->resref_presource + 8ull > M || l->physmem_rsresource + 8ull > M || l->physmem_pmemdesc + 8ull > M ||
	    l->memdesc_pgpu + 8ull > M || l->memdesc_size + 8ull > M || l->memdesc_addrspace + 4ull > M ||
	    l->memdesc_flags + 8ull > M || l->memdesc_pteadjust + 4ull > M || l->memdesc_ptearray + 8ull > M)
		return nvf_fail(why, -EINVAL, "layout: an object offset past %#llx", NVF_X(M));
	if (l->contig_mask == 0 || (l->contig_mask & (l->contig_mask - 1)))
		return nvf_fail(why, -EINVAL, "layout: the contiguous flag %#llx is not one bit", NVF_X(l->contig_mask));
	if (l->transfer_flags_prefer_ce == 0 || (l->transfer_flags_prefer_ce & (l->transfer_flags_prefer_ce - 1)))
		return nvf_fail(why, -EINVAL, "layout: TRANSFER_FLAGS_PREFER_CE %#x is not one bit",
				l->transfer_flags_prefer_ce);
	return 0;
}

static int nvf_chase(const struct nvf_chase_mem *m, const struct nvf_chase_in *in, struct nvf_chase_out *o,
		     char *why)
{
	const struct nvf_rmread_layout *l = in->l;
	__u64 gpus[NVF_RMREAD_MAX_GPUS], pres = 0, v64 = 0, pte0 = 0, flags = 0;
	__u32 gsize[NVF_RMREAD_MAX_GPUS];
	__u32 sz_sys, sz_mgr, sz_gpu, sz_mm, sz_ce, sz_pm, n = 0, i, aspace = 0, adjust = 0, poff = 0;
	int rc, found = -1;

	memset(o, 0, sizeof(*o));
	rc = nvf_layout_check(l, why);
	if (rc)
		return rc;

	/* route 1: g_pSys -> OBJSYS.pGpuMgr -> OBJGPUMGR.gpuHandleIDList[0, numGpuHandles).pGpu (gpumgrGetGpu) */
	if (nvf_rd(m, in->g_pSys, &o->objsys, 8))
		return nvf_fail(why, -EFAULT, "g_pSys at %#llx does not read", NVF_X(in->g_pSys));
	rc = nvf_nvoc(m, in, NVF_OBJSYS, o->objsys, &sz_sys, why);
	if (rc)
		return rc;
	rc = nvf_member(m, o->objsys, sz_sys, l->objsys_pgpumgr, &o->gpumgr, 8, "OBJSYS.pGpuMgr", why);
	if (rc)
		return rc;
	rc = nvf_nvoc(m, in, NVF_OBJGPUMGR, o->gpumgr, &sz_mgr, why);
	if (rc)
		return rc;
	rc = nvf_member(m, o->gpumgr, sz_mgr, l->objgpumgr_num, &n, 4, "OBJGPUMGR.numGpuHandles", why);
	if (rc)
		return rc;
	if (n == 0 || n > l->objgpumgr_list_count)
		return nvf_fail(why, -ENODEV, "OBJGPUMGR.numGpuHandles is %u (the list holds %u)", n,
				l->objgpumgr_list_count);
	for (i = 0; i < n; i++) {
		rc = nvf_member(m, o->gpumgr, sz_mgr, l->objgpumgr_list + i * l->gpu_handle_id_size +
				l->gpu_handle_id_pgpu, &gpus[i], 8, "gpuHandleIDList[].pGpu", why);
		if (rc)
			return rc;
		rc = nvf_nvoc(m, in, NVF_OBJGPU, gpus[i], &gsize[i], why);
		if (rc)
			return rc;
	}
	o->ngpus = n;

	/* the tool's allocation: RsResourceRef.pResource is a RsResource part; its RTTI's offset leads to the object
	   (__nvoc_dynamicCast), which must be a PhysicalMemory whose RsResource part lies at that offset */
	if (nvf_objrd(m, in->resref, l->resref_presource, &pres, 8))
		return nvf_fail(why, -EFAULT, "RsResourceRef.pResource at %#llx does not read",
				NVF_X(in->resref + l->resref_presource));
	if (pres == 0 || nvf_objrd(m, pres, l->rtti_rsresource, &v64, 8))
		return nvf_fail(why, -EFAULT, "the RTTI pointer of the resource at %#llx does not read", NVF_X(pres));
	if (m->in_module(m->ctx, v64, nvf_rtti_len(l)))
		return nvf_fail(why, -ENOENT, "the resource's RTTI pointer %#llx is not in nvidia.ko", NVF_X(v64));
	if (nvf_rd(m, v64 + l->rtti_offset, &poff, 4))
		return nvf_fail(why, -EFAULT, "the RTTI of the resource at %#llx does not read", NVF_X(pres));
	if (poff != l->physmem_rsresource || pres < poff)
		return nvf_fail(why, -ENOENT, "the resource's RTTI offset is %#x, not a PhysicalMemory's RsResource part "
				"(%#x)", poff, l->physmem_rsresource);
	o->physmem = pres - poff;
	rc = nvf_nvoc(m, in, NVF_PHYSMEM, o->physmem, &sz_pm, why);
	if (rc)
		return rc;
	if (l->physmem_rsresource >= sz_pm)
		return nvf_fail(why, -ERANGE, "the RsResource part at +%#x lies past PhysicalMemory's size %#x",
				l->physmem_rsresource, sz_pm);
	rc = nvf_member(m, o->physmem, sz_pm, l->physmem_pmemdesc, &o->memdesc, 8, "PhysicalMemory's Memory.pMemDesc",
			why);
	if (rc)
		return rc;
	if (nvf_objrd(m, o->memdesc, l->memdesc_pgpu, &v64, 8))
		return nvf_fail(why, -EFAULT, "MEMORY_DESCRIPTOR at %#llx does not read", NVF_X(o->memdesc));
	/* route 2: the descriptor's own GPU, which must be one route 1 found */
	for (i = 0; i < n; i++)
		if (gpus[i] == v64)
			found = (int)i;
	if (found < 0)
		return nvf_fail(why, -ENODEV, "the descriptor's pGpu %#llx is none of the %u GPUs OBJGPUMGR lists",
				NVF_X(v64), n);
	o->objgpu = v64;
	sz_gpu = gsize[found];
	rc = nvf_member(m, o->objgpu, sz_gpu, l->objgpu_gpuid, &o->gpu_id, 4, "OBJGPU.gpuId", why);
	if (rc)
		return rc;
	if (o->gpu_id != in->gpu_id)
		return nvf_fail(why, -ENODEV, "the descriptor belongs to GPU id %#x, selected card id %#x",
				o->gpu_id, in->gpu_id);
	if (nvf_objrd(m, o->memdesc, l->memdesc_size, &o->fb_size, 8) ||
	    nvf_objrd(m, o->memdesc, l->memdesc_addrspace, &aspace, 4) ||
	    nvf_objrd(m, o->memdesc, l->memdesc_flags, &flags, 8) ||
	    nvf_objrd(m, o->memdesc, l->memdesc_pteadjust, &adjust, 4) ||
	    nvf_objrd(m, o->memdesc, l->memdesc_ptearray, &pte0, 8))
		return nvf_fail(why, -EFAULT, "a MEMORY_DESCRIPTOR member at %#llx does not read", NVF_X(o->memdesc));
	if (o->fb_size != in->fb_size || o->fb_size == 0)
		return nvf_fail(why, -ENOENT, "the descriptor's Size %#llx is not RM's memSize %#llx", NVF_X(o->fb_size),
				NVF_X(in->fb_size));
	if (aspace != l->addr_fbmem)
		return nvf_fail(why, -ENOENT, "the descriptor's _addressSpace is %u, not ADDR_FBMEM (%u)", aspace,
				l->addr_fbmem);
	if (!(flags & l->contig_mask))
		return nvf_fail(why, -ENOENT, "the descriptor is not PHYSICALLY_CONTIGUOUS (_flags %#llx)", NVF_X(flags));
	o->desc_base = pte0 + adjust;
	if (o->desc_base < pte0 || o->desc_base + o->fb_size < o->desc_base)
		return nvf_fail(why, -ERANGE, "the descriptor's range overflows (start %#llx, Size %#llx)",
				NVF_X(o->desc_base), NVF_X(o->fb_size));

	/* that GPU's MemoryManager: memmgrMemRead's copy engine and the FB region table */
	rc = nvf_member(m, o->objgpu, sz_gpu, l->objgpu_pmemorymanager, &o->memmgr, 8, "OBJGPU's pMemoryManager", why);
	if (rc)
		return rc;
	rc = nvf_nvoc(m, in, NVF_MEMMGR, o->memmgr, &sz_mm, why);
	if (rc)
		return rc;
	rc = nvf_member(m, o->memmgr, sz_mm, l->memmgr_pceutils, &o->ceutils, 8, "MemoryManager.pCeUtils", why);
	if (rc)
		return rc;
	if (o->ceutils == 0)
		return nvf_fail(why, -ENODEV, "MemoryManager.pCeUtils is NULL: memmgrMemRead would copy through the CPU, "
				"not the copy engine");
	rc = nvf_nvoc(m, in, NVF_CEUTILS, o->ceutils, &sz_ce, why);
	if (rc)
		return rc;
	rc = nvf_member(m, o->memmgr, sz_mm, l->memmgr_fbtotalmemsizemb, &o->fb_total_mb, 8,
			"MemoryManager.Ram.fbTotalMemSizeMb", why);
	if (rc)
		return rc;
	rc = nvf_member(m, o->memmgr, sz_mm, l->memmgr_numfbregions, &o->nregions, 4, "MemoryManager.Ram.numFBRegions",
			why);
	if (rc)
		return rc;
	if (o->nregions == 0 || o->nregions > l->memmgr_fbregion_count)
		return nvf_fail(why, -ERANGE, "Ram.numFBRegions is %u (the table holds %u)", o->nregions,
				l->memmgr_fbregion_count);
	for (i = 0; i < o->nregions; i++) {
		__u32 r = l->memmgr_fbregion + i * l->fbregion_size;

		rc = nvf_member(m, o->memmgr, sz_mm, r + l->fbregion_base, &o->region_base[i], 8, "fbRegion[].base", why);
		if (!rc)
			rc = nvf_member(m, o->memmgr, sz_mm, r + l->fbregion_limit, &o->region_limit[i], 8,
					"fbRegion[].limit", why);
		if (!rc)
			rc = nvf_member(m, o->memmgr, sz_mm, r + l->fbregion_rsvd, &o->region_rsvd[i], 1,
					"fbRegion[].bRsvdRegion", why);
		if (!rc)
			rc = nvf_member(m, o->memmgr, sz_mm, r + l->fbregion_protected, &o->region_protected[i], 1,
					"fbRegion[].bProtected", why);
		if (rc)
			return rc;
		if (o->region_limit[i] < o->region_base[i])
			return nvf_fail(why, -ERANGE, "FB region %u: limit %#llx below base %#llx", i,
					NVF_X(o->region_limit[i]), NVF_X(o->region_base[i]));
		if (i && o->region_base[i] <= o->region_limit[i - 1])
			return nvf_fail(why, -ERANGE, "FB region %u at %#llx is not above region %u's limit %#llx", i,
					NVF_X(o->region_base[i]), i - 1, NVF_X(o->region_limit[i - 1]));
	}
	/* the table is RM's own (memmgr's FB regions, sorted): it spans the descriptor, heapBase to its Size */
	if (o->desc_base < o->region_base[0] || o->desc_base + o->fb_size - 1 > o->region_limit[o->nregions - 1])
		return nvf_fail(why, -ERANGE, "the descriptor [%#llx, +%#llx) is not inside the FB region table "
				"[%#llx, %#llx]", NVF_X(o->desc_base), NVF_X(o->fb_size), NVF_X(o->region_base[0]),
				NVF_X(o->region_limit[o->nregions - 1]));
	return 0;
}

/* SETUP: the session's end (physical, exclusive) lies inside the descriptor */
static int nvf_setup_check(const struct nvf_chase_out *o, __u64 read_end, char *why)
{
	if (read_end <= o->desc_base || read_end - o->desc_base > o->fb_size)
		return nvf_fail(why, -ERANGE, "the end %#llx is not inside the descriptor [%#llx, %#llx)", NVF_X(read_end),
				NVF_X(o->desc_base), NVF_X(o->desc_base + o->fb_size));
	return 0;
}

/* one read of `size` bytes at physical `phys`; *off: the descriptor offset memmgrMemRead takes */
static int nvf_read_check(const struct nvf_chase_out *o, __u64 read_end, __u64 phys, __u64 size, __u64 *off,
			  char *why)
{
	__u32 i;

	if (size == 0 || size > NVF_RMREAD_MAX_CHUNK)
		return nvf_fail(why, -EINVAL, "a read of %#llx bytes (at most %#x)", NVF_X(size), NVF_RMREAD_MAX_CHUNK);
	if (phys + size < phys)
		return nvf_fail(why, -ERANGE, "[%#llx, +%#llx) wraps", NVF_X(phys), NVF_X(size));
	if (phys < o->desc_base || phys + size > read_end)
		return nvf_fail(why, -ERANGE, "[%#llx, %#llx) is not inside [%#llx, %#llx)", NVF_X(phys),
				NVF_X(phys + size), NVF_X(o->desc_base), NVF_X(read_end));
	if (phys - o->desc_base + size > o->fb_size)
		return nvf_fail(why, -ERANGE, "[%#llx, %#llx) reaches past the descriptor", NVF_X(phys),
				NVF_X(phys + size));
	for (i = 0; i < o->nregions; i++)
		if (o->region_protected[i] && phys <= o->region_limit[i] && phys + size - 1 >= o->region_base[i])
			return nvf_fail(why, -EPERM, "[%#llx, %#llx) overlaps protected FB region %u [%#llx, %#llx]",
					NVF_X(phys), NVF_X(phys + size), i, NVF_X(o->region_base[i]),
					NVF_X(o->region_limit[i]));
	*off = phys - o->desc_base;
	return 0;
}

/* a chase made under the locks before a read found what SETUP found (its CeUtils may have been re-created) */
static int nvf_same(const struct nvf_chase_out *a, const struct nvf_chase_out *b, char *why)
{
	if (a->objgpu != b->objgpu || a->gpu_id != b->gpu_id || a->memmgr != b->memmgr || a->physmem != b->physmem ||
	    a->memdesc != b->memdesc || a->fb_size != b->fb_size || a->desc_base != b->desc_base ||
	    a->nregions != b->nregions ||
	    memcmp(a->region_base, b->region_base, sizeof(a->region_base)) ||
	    memcmp(a->region_rsvd, b->region_rsvd, sizeof(a->region_rsvd)) ||
	    memcmp(a->region_limit, b->region_limit, sizeof(a->region_limit)) ||
	    memcmp(a->region_protected, b->region_protected, sizeof(a->region_protected)))
		return nvf_fail(why, -ESTALE, "RM's objects changed since SETUP (GPU, MemoryManager, descriptor or regions)");
	return 0;
}

#endif
