// SPDX-License-Identifier: GPL-2.0
/*
 * nvf_rmread_harness -- the module's checks (nvf_rmread_chase.h) and the tool's layout reader
 * (nvf_rmread_layoutfile.h) run in userspace over a synthetic memory image (tests/test_rmread.py builds it with
 * nvforensics.rm.synth and a real ISF). Test-only: it touches no device.
 *
 *   nvf_rmread_harness keys                       the layout keys the tool reads, one per line
 *   nvf_rmread_harness layout FILE                read a layout file: "ok" and each key's value, or "refused: ..."
 *   nvf_rmread_harness chase MEM LAYOUT SETUP [poke VA VALUE]... [PHYS SIZE]...
 *       MEM    "NVFMEM01", u64 nseg, nseg x {u64 va, u64 size, u64 pa}, u64 nbytes, the physical bytes
 *       SETUP  "name 0x<hex>" lines: g_pSys, classdef.<class>, resref, fb_size, read_end, and module_lo /
 *              module_hi, the range that stands for nvidia.ko's memory (the module's within_module_core)
 *       then nvf_layout_check, nvf_chase and nvf_setup_check as SETUP runs them; each `poke` (a u64 written into
 *       the image: RM changing its objects after SETUP); the chase again and nvf_same as each READ starts; and
 *       nvf_read_check for each PHYS SIZE pair; prints what the module would record, or "refused: <why>"
 *
 * Exit 0 when every step passed, 1 when one refused, 2 on a usage or input error.
 */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nvf_rmread_chase.h"
#include "nvf_rmread_layoutfile.h"

struct seg { uint64_t va, size, pa; };
struct mem { struct seg *s; uint64_t n; uint8_t *bytes; uint64_t nbytes; uint64_t module_lo, module_hi, static_g_psys, ram_lo, ram_hi, vmalloc_lo, vmalloc_hi, deny_pa, trap_lo, trap_hi; };

static int mem_in_module(void *ctx, __u64 addr, __u32 len)
{
	struct mem *m = ctx;

	return len && addr + len > addr && addr >= m->module_lo && addr + len <= m->module_hi ? 0 : -1;
}

static int mem_translate(void *ctx, __u64 va, __u64 *pa)
{
	struct mem *m = ctx;
	uint64_t i;

	if (!((va >= m->ram_lo && va < m->ram_hi) || (va >= m->vmalloc_lo && va < m->vmalloc_hi)))
		return -1;
	for (i = 0; i < m->n; i++)
		if (va >= m->s[i].va && va - m->s[i].va < m->s[i].size) {
			*pa = m->s[i].pa + va - m->s[i].va;
			return 0;
		}
	return -1;
}

static int mem_ram_page(void *ctx, __u64 pa)
{
	struct mem *m = ctx;
	return pa < m->nbytes && pa != m->deny_pa ? 0 : -1;
}

static int mem_in_ram(void *ctx, __u64 addr, __u32 len)
{
	const struct nvf_ram_ops ops = { .translate=mem_translate, .ram_page=mem_ram_page, .ctx=ctx };
	return nvf_ram_range(&ops, addr, len, 4096);
}

static int mem_read(void *ctx, __u64 addr, void *dst, __u32 len)
{
	struct mem *m = ctx;
	uint8_t *d = dst;

	/* G-1: the VA reader is for static metadata only. The synthetic g_pSys
	 * symbol is a separate ktext mapping; dynamic vmalloc objects are not. */
	if (mem_in_module(ctx, addr, len) && !(addr == m->static_g_psys && len == 8)) {
		puts("FORBIDDEN_READ: dynamic object through original VA");
		return -1;
	}

	if (m->trap_hi > m->trap_lo && addr < m->trap_hi && addr + len > m->trap_lo) {
		puts("FORBIDDEN_READ");
		return -1;
	}

	while (len) {
		uint64_t i, take;

		for (i = 0; i < m->n; i++)
			if (addr >= m->s[i].va && addr - m->s[i].va < m->s[i].size)
				break;
		if (i == m->n)
			return -1;
		take = m->s[i].size - (addr - m->s[i].va);
		if (take > len)
			take = len;
		if (m->s[i].pa + (addr - m->s[i].va) + take > m->nbytes)
			return -1;
		memcpy(d, m->bytes + m->s[i].pa + (addr - m->s[i].va), take);
		d += take;
		addr += take;
		len -= (__u32)take;
	}
	return 0;
}

static int mem_copy_page(void *ctx, __u64 pa, __u32 offset, void *dst, __u32 len)
{
	struct mem *m = ctx;
	if (pa == m->deny_pa) { puts("FORBIDDEN_READ"); return -1; }
	if (offset >= 4096 || len > 4096 - offset || pa + offset + len < pa || pa + offset + len > m->nbytes)
		return -1;
	memcpy(dst, m->bytes + pa + offset, len);
	return 0;
}

static int mem_read_ram(void *ctx, __u64 addr, void *dst, __u32 len)
{
	const struct nvf_ram_ops ops = { .translate=mem_translate, .ram_page=mem_ram_page,
								   .ctx=ctx, .copy_page=mem_copy_page };
	return nvf_ram_read(&ops, addr, dst, len, 4096);
}

static int mem_write64(struct mem *m, uint64_t addr, uint64_t v)
{
	uint64_t i;

	for (i = 0; i < m->n; i++)
		if (addr >= m->s[i].va && addr - m->s[i].va + 8 <= m->s[i].size &&
		    m->s[i].pa + (addr - m->s[i].va) + 8 <= m->nbytes) {
			memcpy(m->bytes + m->s[i].pa + (addr - m->s[i].va), &v, 8);
			return 0;
		}
	return -1;
}

static int load_mem(const char *path, struct mem *m)
{
	FILE *f = fopen(path, "rb");
	char magic[8];
	uint64_t i;

	if (!f || fread(magic, 1, 8, f) != 8 || memcmp(magic, "NVFMEM01", 8) || fread(&m->n, 8, 1, f) != 1 ||
	    m->n > 1u << 20)
		return -1;
	m->s = calloc(m->n ? m->n : 1, sizeof(*m->s));
	for (i = 0; i < m->n; i++)
		if (fread(&m->s[i], sizeof(m->s[i]), 1, f) != 1)
			return -1;
	if (fread(&m->nbytes, 8, 1, f) != 1 || m->nbytes > (1ull << 32))
		return -1;
	m->bytes = malloc(m->nbytes ? m->nbytes : 1);
	if (!m->bytes || fread(m->bytes, 1, m->nbytes, f) != m->nbytes)
		return -1;
	fclose(f);
	return 0;
}

static int load_setup(const char *path, struct nvf_chase_in *in, __u64 *read_end, struct mem *mem)
{
	static const char *const cls[NVF_NCLASS] = NVF_RMREAD_CLASS_NAMES;
	char line[256], name[128];
	unsigned long long v;
	unsigned seen = 0;
	FILE *f = fopen(path, "r");
	int c;

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%127s 0x%llx", name, &v) != 2)
			return -1;
		if (!strcmp(name, "g_pSys")) {
			in->g_pSys = v;
			mem->static_g_psys = v;
			seen |= 1;
		} else if (!strcmp(name, "resref")) {
			in->resref = v;
			seen |= 2;
		} else if (!strcmp(name, "fb_size")) {
			in->fb_size = v;
			seen |= 4;
		} else if (!strcmp(name, "gpu_id")) {
			if (v > 0xffffffffu) return -1;
			in->gpu_id = (__u32)v;
		} else if (!strcmp(name, "read_end")) {
			*read_end = v;
			seen |= 8;
		} else if (!strcmp(name, "module_lo")) {
			mem->module_lo = v;
			seen |= 1u << 30;
		} else if (!strcmp(name, "module_hi")) {
			mem->module_hi = v;
			seen |= 1u << 31;
		} else if (!strcmp(name, "ram_lo")) { mem->ram_lo = v;
		} else if (!strcmp(name, "ram_hi")) { mem->ram_hi = v;
		} else if (!strcmp(name, "vmalloc_lo")) { mem->vmalloc_lo = v;
		} else if (!strcmp(name, "vmalloc_hi")) { mem->vmalloc_hi = v;
		} else if (!strcmp(name, "deny_pa")) { mem->deny_pa = v;
		} else if (!strcmp(name, "trap_lo")) { mem->trap_lo = v;
		} else if (!strcmp(name, "trap_hi")) { mem->trap_hi = v;
		} else if (!strncmp(name, "classdef.", 9)) {
			for (c = 0; c < NVF_NCLASS && strcmp(name + 9, cls[c]); c++)
				;
			if (c == NVF_NCLASS)
				return -1;
			in->classdef[c] = v;
			seen |= 16u << c;
		} else {
			return -1;
		}
	}
	fclose(f);
	return seen == (15u | (((1u << NVF_NCLASS) - 1) << 4) | (3u << 30)) ? 0 : -1;
}

int main(int argc, char **argv)
{
	struct nvf_layout_file lf;
	char why[NVF_WHY_LEN];
	size_t i;

	if (argc == 2 && !strcmp(argv[1], "keys")) {
		for (i = 0; i < NVF_NFIELDS; i++)
			printf("%s\n", nvf_fields[i].key);
		return 0;
	}
	if (argc == 3 && !strcmp(argv[1], "layout")) {
		if (nvf_layout_read(argv[2], &lf, why, sizeof(why))) {
			printf("refused: %s\n", why);
			return 1;
		}
		printf("ok\n");
		for (i = 0; i < NVF_NFIELDS; i++) {
			const struct nvf_field *fd = &nvf_fields[i];
			const char *base = fd->kind == NVF_T64 ? (const char *)&lf.t : (const char *)&lf.l;
			unsigned long long v = fd->kind == NVF_L32 ? *(const __u32 *)(base + fd->off)
							     : *(const __u64 *)(base + fd->off);

			printf("%s %#llx\n", fd->key, v);
		}
		printf("meta.tag %s\nmeta.flavor %s\nmeta.arch %s\nmeta.build %s\n", lf.tag, lf.flavor, lf.arch, lf.build);
		return 0;
	}
	if (argc >= 5 && !strcmp(argv[1], "chase")) {
		struct mem mem = { .deny_pa = ~0ull };
		struct nvf_chase_mem m = { .read=mem_read, .in_module=mem_in_module, .in_ram=mem_in_ram,
								   .ctx=&mem, .read_ram=mem_read_ram };
		struct nvf_chase_in in = { 0 };
		struct nvf_chase_out o, o2;
		__u64 read_end = 0, off = 0;
		int rc, bad = 0, a = 5;

		if (load_mem(argv[2], &mem)) {
			fprintf(stderr, "bad memory image %s\n", argv[2]);
			return 2;
		}
		if (nvf_layout_read(argv[3], &lf, why, sizeof(why))) {
			printf("refused: %s\n", why);
			return 1;
		}
		if (load_setup(argv[4], &in, &read_end, &mem)) {
			fprintf(stderr, "bad setup %s\n", argv[4]);
			return 2;
		}
		in.l = &lf.l;
		rc = nvf_chase(&m, &in, &o, why);
		if (!rc)
			rc = nvf_setup_check(&o, read_end, why);
		for (a = 5; !rc && a + 2 < argc && !strcmp(argv[a], "poke"); a += 3)
			if (mem_write64(&mem, strtoull(argv[a + 1], NULL, 0), strtoull(argv[a + 2], NULL, 0))) {
				fprintf(stderr, "poke %s: not in the image\n", argv[a + 1]);
				return 2;
			}
		if ((argc - a) % 2) {
			fprintf(stderr, "reads come in PHYS SIZE pairs\n");
			return 2;
		}
		if (!rc)                        /* what each READ does first: the chase again, compared with SETUP's */
			rc = nvf_chase(&m, &in, &o2, why);
		if (!rc)
			rc = nvf_same(&o, &o2, why);
		if (rc) {
			printf("refused: %s\n", why);
			return 1;
		}
		printf("ok\nobjsys %#llx\ngpumgr %#llx\nobjgpu %#llx\nmemmgr %#llx\nceutils %#llx\nphysmem %#llx\n"
		       "memdesc %#llx\nfb_size %#llx\ndesc_base %#llx\nfb_total_mb %#llx\nngpus %u\nnregions %u\n",
		       NVF_X(o.objsys), NVF_X(o.gpumgr), NVF_X(o.objgpu), NVF_X(o.memmgr), NVF_X(o.ceutils),
		       NVF_X(o.physmem), NVF_X(o.memdesc), NVF_X(o.fb_size), NVF_X(o.desc_base), NVF_X(o.fb_total_mb),
		       o.ngpus, o.nregions);
		for (i = 0; i < o.nregions; i++)
			printf("region %zu %#llx %#llx %u %u\n", i, NVF_X(o.region_base[i]), NVF_X(o.region_limit[i]),
			       o.region_rsvd[i], o.region_protected[i]);
		for (; a + 1 < argc; a += 2) {
			__u64 phys = strtoull(argv[a], NULL, 0), size = strtoull(argv[a + 1], NULL, 0);

			if (nvf_read_check(&o, read_end, phys, size, &off, why)) {
				printf("read %#llx %#llx refused: %s\n", NVF_X(phys), NVF_X(size), why);
				bad = 1;
			} else {
				printf("read %#llx %#llx ok %#llx\n", NVF_X(phys), NVF_X(size), NVF_X(off));
			}
		}
		return bad;
	}
	fprintf(stderr, "usage: %s keys | layout FILE | chase MEM LAYOUT SETUP [poke VA VALUE]... [PHYS SIZE]...\n",
		argv[0]);
	return 2;
}
