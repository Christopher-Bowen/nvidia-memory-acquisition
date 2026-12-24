/* SPDX-License-Identifier: GPL-2.0 */
/*
 * nvf_rmread_layoutfile.h -- the tool's reader of the layout file (userspace: nvf-rmread and the test harness).
 *
 * The file is what nvforensics/rm/rmread_layout.py writes from one profile:
 *
 *     nvf-rmread-layout 2
 *     meta.<name> <text>          provenance: tag, flavor, arch, build, nvrm_id, the profile's and its files' hashes
 *     <key> 0x<hex>               one per value, every key below exactly once
 *
 * Strict: a line that is none of these, an unknown or repeated key or meta name, a value that does not fit its
 * field, or a key left out refuses the whole file. Nothing has a default.
 */
#ifndef NVF_RMREAD_LAYOUTFILE_H
#define NVF_RMREAD_LAYOUTFILE_H

#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nvf_rmread_uapi.h"

#define NVF_LAYOUT_SCHEMA "nvf-rmread-layout 2"

/* what the tool uses itself (the module never sees these) */
struct nvf_tool_consts {
	__u64 pte_kind_pitch;           /* tool.PTE_KIND_PITCH: the allocation's kind, one value in every chip family */
	__u64 rm_page_size;             /* tool.RM_PAGE_SIZE: reads are aligned to it */
	__u64 rm_page_size_huge;        /* tool.RM_PAGE_SIZE_HUGE: the allocation's page size */
	__u64 rs_unique_base;           /* tool.RS_UNIQUE_HANDLE_BASE / _RANGE: RM's own handles, which the tool's */
	__u64 rs_unique_range;          /*   handles stay out of */
};

struct nvf_layout_file {
	struct nvf_rmread_layout l;
	struct nvf_tool_consts t;
	char tag[32], flavor[16], arch[32], build[32];
	char nvrm_id[256], profile[128], profile_json_sha256[72], isf_sha256[72], rm_tables_sha256[72];
	char writer_sha256[72];
};

enum nvf_field_kind { NVF_L32, NVF_L64, NVF_T64 };

struct nvf_field {
	const char *key;
	enum nvf_field_kind kind;
	size_t off;                     /* into struct nvf_rmread_layout (L) or struct nvf_tool_consts (T) */
};

#define L32(k, f) { k, NVF_L32, offsetof(struct nvf_rmread_layout, f) }
#define L64(k, f) { k, NVF_L64, offsetof(struct nvf_rmread_layout, f) }
#define T64(k, f) { k, NVF_T64, offsetof(struct nvf_tool_consts, f) }

static const struct nvf_field nvf_fields[] = {
	L32("classid.OBJSYS", classid[NVF_OBJSYS]),
	L32("classid.OBJGPUMGR", classid[NVF_OBJGPUMGR]),
	L32("classid.OBJGPU", classid[NVF_OBJGPU]),
	L32("classid.MemoryManager", classid[NVF_MEMMGR]),
	L32("classid.CeUtils", classid[NVF_CEUTILS]),
	L32("classid.PhysicalMemory", classid[NVF_PHYSMEM]),
	L32("const.ADDR_FBMEM", addr_fbmem),
	L32("const.GPUS_LOCK_FLAGS_NONE", gpus_lock_flags_none),
	L64("const.MEMDESC_FLAGS_PHYSICALLY_CONTIGUOUS", contig_mask),
	L32("const.RMAPI_LOCK_FLAGS_WRITE", rmapi_lock_flags_write),
	L32("const.RM_LOCK_MODULES_MEM", rm_lock_modules_mem),
	L32("const.TRANSFER_FLAGS_PREFER_CE", transfer_flags_prefer_ce),
	L32("fb_region.bProtected", fbregion_protected),
	L32("fb_region.bRsvdRegion", fbregion_rsvd),
	L32("fb_region.base", fbregion_base),
	L32("fb_region.limit", fbregion_limit),
	L32("fb_region.size", fbregion_size),
	L32("gpu_handle_id.pGpu", gpu_handle_id_pgpu),
	L32("gpu_handle_id.size", gpu_handle_id_size),
	L32("memdesc.PteAdjust", memdesc_pteadjust),
	L32("memdesc.Size", memdesc_size),
	L32("memdesc._addressSpace", memdesc_addrspace),
	L32("memdesc._flags", memdesc_flags),
	L32("memdesc._pteArray", memdesc_ptearray),
	L32("memdesc.pGpu", memdesc_pgpu),
	L32("memmgr.Ram.fbRegion", memmgr_fbregion),
	L32("memmgr.Ram.fbRegion.count", memmgr_fbregion_count),
	L32("memmgr.Ram.fbTotalMemSizeMb", memmgr_fbtotalmemsizemb),
	L32("memmgr.Ram.numFBRegions", memmgr_numfbregions),
	L32("memmgr.pCeUtils", memmgr_pceutils),
	L32("nvoc.classdef_classinfo", classdef_classinfo),
	L32("nvoc.classid_bits", classid_bits),
	L32("nvoc.classid_shift", classid_shift),
	L32("nvoc.classinfo_classid", classinfo_classid),
	L32("nvoc.classinfo_size", classinfo_size),
	L32("nvoc.rtti.OBJSYS", rtti[NVF_OBJSYS]),
	L32("nvoc.rtti.OBJGPUMGR", rtti[NVF_OBJGPUMGR]),
	L32("nvoc.rtti.OBJGPU", rtti[NVF_OBJGPU]),
	L32("nvoc.rtti.MemoryManager", rtti[NVF_MEMMGR]),
	L32("nvoc.rtti.CeUtils", rtti[NVF_CEUTILS]),
	L32("nvoc.rtti.PhysicalMemory", rtti[NVF_PHYSMEM]),
	L32("nvoc.rtti.RsResource", rtti_rsresource),
	L32("nvoc.rtti_classdef", rtti_classdef),
	L32("nvoc.rtti_offset", rtti_offset),
	L32("objgpu.pMemoryManager", objgpu_pmemorymanager),
	L32("objgpu.gpuId", objgpu_gpuid),
	L32("objgpumgr.gpuHandleIDList", objgpumgr_list),
	L32("objgpumgr.gpuHandleIDList.count", objgpumgr_list_count),
	L32("objgpumgr.numGpuHandles", objgpumgr_num),
	L32("objsys.pGpuMgr", objsys_pgpumgr),
	L32("physmem.RsResource", physmem_rsresource),
	L32("physmem.pMemDesc", physmem_pmemdesc),
	L32("resref.pResource", resref_presource),
	T64("tool.PTE_KIND_PITCH", pte_kind_pitch),
	T64("tool.RM_PAGE_SIZE", rm_page_size),
	T64("tool.RM_PAGE_SIZE_HUGE", rm_page_size_huge),
	T64("tool.RS_UNIQUE_HANDLE_BASE", rs_unique_base),
	T64("tool.RS_UNIQUE_HANDLE_RANGE", rs_unique_range),
	L32("transfer_surface.offset", ts_offset),
	L32("transfer_surface.pMemDesc", ts_pmemdesc),
	L32("transfer_surface.size", ts_size),
};
#define NVF_NFIELDS (sizeof(nvf_fields) / sizeof(nvf_fields[0]))

#undef L32
#undef L64
#undef T64

struct nvf_meta {
	const char *name;
	size_t off, len;                /* into struct nvf_layout_file */
};

#define M(n) { #n, offsetof(struct nvf_layout_file, n), sizeof(((struct nvf_layout_file *)0)->n) }
static const struct nvf_meta nvf_metas[] = {
	M(tag), M(flavor), M(arch), M(build), M(nvrm_id), M(profile), M(profile_json_sha256), M(isf_sha256),
	M(rm_tables_sha256), M(writer_sha256),
};
#undef M
#define NVF_NMETAS (sizeof(nvf_metas) / sizeof(nvf_metas[0]))

/* 0, or -1 with the reason in why[len] */
static int nvf_layout_read(const char *path, struct nvf_layout_file *out, char *why, size_t len)
{
	unsigned char seen[NVF_NFIELDS] = { 0 }, mseen[NVF_NMETAS] = { 0 };
	char line[512];
	FILE *f;
	int lineno = 0, rc = -1;
	size_t i;

	memset(out, 0, sizeof(*out));
	f = fopen(path, "r");
	if (!f) {
		snprintf(why, len, "%s: %s", path, strerror(errno));
		return -1;
	}
	while (fgets(line, sizeof(line), f)) {
		size_t n = strlen(line);
		char *sp, *key, *val, *end;
		unsigned long long v;

		lineno++;
		if (n == 0 || line[n - 1] != '\n') {
			snprintf(why, len, "%s:%d: a line without its newline, or longer than %zu bytes", path, lineno,
				 sizeof(line) - 2);
			goto out;
		}
		line[--n] = 0;
		if (lineno == 1) {
			if (strcmp(line, NVF_LAYOUT_SCHEMA)) {
				snprintf(why, len, "%s:1: %.60s is not \"%s\"", path, line, NVF_LAYOUT_SCHEMA);
				goto out;
			}
			continue;
		}
		sp = strchr(line, ' ');
		if (!sp || sp == line || !sp[1]) {
			snprintf(why, len, "%s:%d: not \"key value\"", path, lineno);
			goto out;
		}
		*sp = 0;
		key = line;
		val = sp + 1;
		if (!strncmp(key, "meta.", 5)) {
			for (i = 0; i < NVF_NMETAS && strcmp(key + 5, nvf_metas[i].name); i++)
				;
			if (i == NVF_NMETAS || mseen[i]) {
				snprintf(why, len, "%s:%d: %s meta %s", path, lineno, i == NVF_NMETAS ? "unknown" : "repeated",
					 key);
				goto out;
			}
			if (strlen(val) >= nvf_metas[i].len) {
				snprintf(why, len, "%s:%d: %s is longer than %zu bytes", path, lineno, key, nvf_metas[i].len - 1);
				goto out;
			}
			mseen[i] = 1;
			strcpy((char *)out + nvf_metas[i].off, val);
			continue;
		}
		for (i = 0; i < NVF_NFIELDS && strcmp(key, nvf_fields[i].key); i++)
			;
		if (i == NVF_NFIELDS || seen[i]) {
			snprintf(why, len, "%s:%d: %s key %s", path, lineno, i == NVF_NFIELDS ? "unknown" : "repeated", key);
			goto out;
		}
		if (strncmp(val, "0x", 2) || !val[2] || strspn(val + 2, "0123456789abcdef") != strlen(val + 2) ||
		    strlen(val + 2) > 16) {
			snprintf(why, len, "%s:%d: %s's value %.40s is not 0x<lowercase hex>", path, lineno, key, val);
			goto out;
		}
		errno = 0;
		v = strtoull(val + 2, &end, 16);
		if (errno || *end) {
			snprintf(why, len, "%s:%d: %s's value does not parse", path, lineno, key);
			goto out;
		}
		seen[i] = 1;
		switch (nvf_fields[i].kind) {
		case NVF_L32:
			if (v > 0xffffffffull) {
				snprintf(why, len, "%s:%d: %s = %#llx does not fit a u32", path, lineno, key, v);
				goto out;
			}
			*(__u32 *)((char *)&out->l + nvf_fields[i].off) = (__u32)v;
			break;
		case NVF_L64:
			*(__u64 *)((char *)&out->l + nvf_fields[i].off) = v;
			break;
		case NVF_T64:
			*(__u64 *)((char *)&out->t + nvf_fields[i].off) = v;
			break;
		}
	}
	if (ferror(f)) {
		snprintf(why, len, "%s: read error", path);
		goto out;
	}
	if (lineno == 0) {
		snprintf(why, len, "%s: empty", path);
		goto out;
	}
	for (i = 0; i < NVF_NFIELDS; i++)
		if (!seen[i]) {
			snprintf(why, len, "%s: no %s", path, nvf_fields[i].key);
			goto out;
		}
	for (i = 0; i < NVF_NMETAS; i++)
		if (!mseen[i]) {
			snprintf(why, len, "%s: no meta.%s", path, nvf_metas[i].name);
			goto out;
		}
	rc = 0;
out:
	fclose(f);
	return rc;
}

#endif
