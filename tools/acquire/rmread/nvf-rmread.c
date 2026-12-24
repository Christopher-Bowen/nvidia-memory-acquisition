// SPDX-License-Identifier: GPL-2.0
/*
 * nvf-rmread -- read [START, START + LENGTH) of the framebuffer into a file through nvf_rmread.ko
 * (Stage 4 PR 4-2b-2). Run as root, with the module loaded, on a driver whose layout file was written from its
 * profile (nvforensics/rm/rmread_layout.py; audited tags only).
 *
 *   nvf-rmread --layout FILE -s START -b LENGTH -o OUT [--chunk BYTES]
 *   nvf-rmread --layout FILE --info
 *
 * -s/-b/-o as gpu-tlb's dumper takes them (tools/capture/session.py): OUT holds byte (START + i) of the framebuffer
 * at file offset i, so the session's gates apply unchanged (exact size, no holes). OUT must not exist.
 *
 * What it does, in this order, stopping at the first thing that is not as expected:
 *   1. checks that the tag it was built for (NV_VERSION_STRING of the tree it was compiled against) is an audited
 *      one; reads the layout file (strict: nvf_rmread_layoutfile.h), which must be that tag's; checks that
 *      /proc/driver/nvidia/version names the layout's driver (NVIDIA UNIX Open Kernel Module for <arch>  <version>
 *      <build> Build). A profile is chosen by that key, not by its NVRM_ID: the box's 570 module is NVIDIA's own
 *      build, its profile a build from the same source (docs/runs, box run 3)
 *   2. resolves RM's functions, g_pSys and the six class defs in /proc/kallsyms: one [nvidia] line each
 *   3. on /dev/nvidiactl: CARD_INFO (unique PCI match, or exactly one GPU without a selector), ATTACH_GPUS_TO_FD,
 *      /dev/nvidia<minor> with REGISTER_FD; GPU_GET_ID_INFO_V2 supplies the RM device/subdevice instances for
 *      NV01_DEVICE_0 and NV20_SUBDEVICE_0 after NV01_ROOT; NV01_MEMORY_LOCAL_PHYSICAL uses the PITCH kind,
 *      huge pages: the layout's tool.* values), whose memSize RM returns. The ABI is the tag's own headers, compiled
 *      in (make NV_SRC=<tree>); the handles stay out of RM's own range
 *   4. SETUP on /dev/nvf_rmread with read_end = START + LENGTH, then INFO
 *   5. reads in chunks (--chunk, default NVF_RMREAD_DEFAULT_CHUNK, 1 MiB: RM's own block size; a multiple of
 *      RM_PAGE_SIZE), writing each as it arrives. On
 *      NV_ERR_NO_MEMORY the chunk is halved (to one RM page at least) and the same address read again; any other
 *      failure stops the run with OUT short. Nothing is ever written that was not read.
 *
 * --info and every run print the region table and where its top run of reserved regions starts (the session's
 * first-boot bound, rule (i)): the tool does not know which part of the framebuffer faults when read, and only the
 * end it is given (the session's bound) keeps a read out of it. The session (PR 4-2b-3) reads these lines from
 * --info and compares the table with the facts its bound came from. Numbers print as 0x<hex>, zero as 0x0; stdout
 * is line-buffered, so a pipe (the session's log beside each image) gets each line as it is printed.
 *
 * Test only: NVF_RMREAD_TEST_PROC=<dir> reads <dir>/driver/nvidia/version and <dir>/kallsyms instead of /proc's and
 * stops after step 2, before any device is opened (the suite runs the tool's own checks with it, on any machine).
 *
 * Exit 0: OUT holds the whole range. 1: refused before anything was read. 2: a read failed; OUT holds what was read
 * before it. A successful exit is required alongside the file and kernel-log gates; a complete file alone does
 * not establish that its final flush succeeded.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* the driver's ABI, from the tag's headers (make NV_SRC=...) */
#include "nvtypes.h"
#include "nvos.h"
#include "nvstatus.h"
#include "class/cl0000.h"
#include "class/cl0080.h"
#include "class/cl2080.h"
#include "class/cl00c2.h"
#include "ctrl/ctrl0000/ctrl0000gpu.h"
#include "nvmisc.h"
#include "nv_escape.h"
#include "nv-ioctl-numbers.h"
#include "nv-ioctl.h"
#include "nvUnixVersion.h"           /* NV_VERSION_STRING: the tag these headers are (make defines NV_LINUX) */

#include "nvf_rmread_uapi.h"
#include "nvf_rmread_layoutfile.h"
#include "nvf_rmread_gpu.h"

#define MIB (1ull << 20)

static void die(int code, const char *fmt, ...) __attribute__((noreturn, format(printf, 2, 3)));
static void die(int code, const char *fmt, ...)
{
	va_list ap;

	fflush(stdout);
	fprintf(stderr, "nvf-rmread: ");
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fprintf(stderr, "\n");
	exit(code);
}

/* 0x<hex> or a decimal without leading zeroes: nothing strtoull would read as octal or with a sign or blanks */
static unsigned long long num(const char *s, const char *what)
{
	int hex = s[0] == '0' && s[1] == 'x';
	const char *d = hex ? s + 2 : s;
	char *end;
	unsigned long long v;

	if (!*d || strspn(d, hex ? "0123456789abcdefABCDEF" : "0123456789") != strlen(d) || (!hex && d[0] == '0' && d[1]))
		die(1, "%s: %s is not 0x<hex> or a decimal number", what, s);
	errno = 0;
	v = strtoull(d, &end, hex ? 16 : 10);
	if (errno || *end)
		die(1, "%s: %s is not a number the tool takes", what, s);
	return v;
}

static const char *proc_path(const char *name, char *buf, size_t len)
{
	const char *root = getenv("NVF_RMREAD_TEST_PROC");

	if (!root)
		snprintf(buf, len, "/proc/%s", name);
	else
		snprintf(buf, len, "%s/%s", root, name);
	return buf;
}

/* /proc/driver/nvidia/version's first line names the layout's driver: its tokens hold, in a row,
   NVIDIA UNIX Open Kernel Module for <arch> <version> <build> Build */
static void check_driver(const struct nvf_layout_file *lf)
{
	const char *want[10] = { "NVIDIA", "UNIX", "Open", "Kernel", "Module", "for", lf->arch, lf->tag, lf->build,
				 "Build" };
	char line[512], *tok[64], *save = NULL, *t;
	int n = 0, i, j;
	FILE *f;

	if (strcmp(lf->flavor, "open"))
		die(1, "the layout is for the %s module; the reader is for the open one", lf->flavor);
	char path[512];

	f = fopen(proc_path("driver/nvidia/version", path, sizeof(path)), "r");
	if (!f || !fgets(line, sizeof(line), f))
		die(1, "%s: %s", path, strerror(errno ? errno : EIO));
	fclose(f);
	for (t = strtok_r(line, " \t\n", &save); t && n < 64; t = strtok_r(NULL, " \t\n", &save))
		tok[n++] = t;
	for (i = 0; i + 10 <= n; i++) {
		for (j = 0; j < 10 && !strcmp(tok[i + j], want[j]); j++)
			;
		if (j == 10)
			return;
	}
	die(1, "the loaded driver is not the layout's (open, %s, %s, %s): /proc/driver/nvidia/version does not name it",
	    lf->arch, lf->tag, lf->build);
}

/* one [nvidia] line in /proc/kallsyms for each name */
static void resolve(const char *const *names, int count, __u64 *out)
{
	char line[512], name[256], mod[64];
	unsigned long long a;
	char type;
	int i, *seen = calloc(count, sizeof(int));
	char path[512];
	FILE *f = fopen(proc_path("kallsyms", path, sizeof(path)), "r");

	if (!f || !seen)
		die(1, "%s: %s", path, strerror(errno));
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%llx %c %255s [%63[^]]]", &a, &type, name, mod) != 4 || strcmp(mod, NVF_RMREAD_OWNER))
			continue;
		for (i = 0; i < count; i++)
			if (!strcmp(name, names[i])) {
				if (seen[i]++)
					die(1, "%s is in more than one [%s] line of /proc/kallsyms", names[i],
					    NVF_RMREAD_OWNER);
				out[i] = a;
			}
	}
	fclose(f);
	for (i = 0; i < count; i++) {
		if (!seen[i])
			die(1, "%s is not in /proc/kallsyms as an [%s] symbol", names[i], NVF_RMREAD_OWNER);
		if (!out[i])
			die(1, "/proc/kallsyms shows %s at 0: run as root (kptr_restrict)", names[i]);
	}
	free(seen);
}

static int ctl = -1;

static void gpu_instances(NvHandle client, NvU32 gpu_id, NV0000_CTRL_GPU_GET_ID_INFO_V2_PARAMS *info)
{
	NVOS54_PARAMETERS p = { 0 };

	memset(info, 0, sizeof(*info));
	info->gpuId = gpu_id;
	p.hClient = client;
	p.hObject = client;
	p.cmd = NV0000_CTRL_CMD_GPU_GET_ID_INFO_V2;
	p.params = (NvP64)(uintptr_t)info;
	p.paramsSize = sizeof(*info);
	if (ioctl(ctl, _IOWR(NV_IOCTL_MAGIC, NV_ESC_RM_CONTROL, NVOS54_PARAMETERS), &p) < 0)
		die(1, "GPU_GET_ID_INFO_V2: %s", strerror(errno));
	if (p.status != NV_OK)
		die(1, "GPU_GET_ID_INFO_V2: NV_STATUS 0x%x", p.status);
	if (info->gpuId != gpu_id || info->deviceInstance >= NV_MAX_DEVICES ||
	    info->subDeviceInstance >= NV2080_MAX_SUBDEVICES ||
	    FLD_TEST_DRF(0000, _CTRL_GPU_ID_INFO, _LINKED_INTO_SLI_DEVICE, _TRUE, info->gpuFlags))
		die(1, "GPU_GET_ID_INFO_V2: inconsistent identity or unsupported linked GPU device");
}

static NV_STATUS rm_alloc(NvHandle root, NvHandle parent, NvHandle obj, NvU32 cls, void *params, NvU32 size,
			  const char *what)
{
	NVOS21_PARAMETERS p;

	memset(&p, 0, sizeof(p));
	p.hRoot = root;
	p.hObjectParent = parent;
	p.hObjectNew = obj;
	p.hClass = cls;
	p.pAllocParms = (NvP64)(uintptr_t)params;
	p.paramsSize = size;
	if (ioctl(ctl, _IOWR(NV_IOCTL_MAGIC, NV_ESC_RM_ALLOC, NVOS21_PARAMETERS), &p) < 0)
		die(1, "RM_ALLOC %s: %s", what, strerror(errno));
	if (p.status != NV_OK)
		die(1, "RM_ALLOC %s: NV_STATUS 0x%x", what, p.status);
	return NV_OK;
}

static void rm_free(NvHandle root, NvHandle parent, NvHandle obj)
{
	NVOS00_PARAMETERS p;

	memset(&p, 0, sizeof(p));
	p.hRoot = root;
	p.hObjectParent = parent;
	p.hObjectOld = obj;
	if (ioctl(ctl, _IOWR(NV_IOCTL_MAGIC, NV_ESC_RM_FREE, NVOS00_PARAMETERS), &p) < 0 || p.status != NV_OK)
		fprintf(stderr, "nvf-rmread: RM_FREE 0x%x: %s, NV_STATUS 0x%x\n", obj, strerror(errno), p.status);
}

static double now(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static void usage(const char *argv0)
{
	fprintf(stderr, "usage: %s --layout FILE [--gpu-pci DOMAIN:BUS:SLOT.FUNCTION] -s START -b LENGTH -o OUT [--chunk BYTES]\n"
			"       %s --layout FILE [--gpu-pci DOMAIN:BUS:SLOT.FUNCTION] --info\n", argv0, argv0);
	exit(1);
}

int main(int argc, char **argv)
{
	static const char *const fn_names[NVF_NFN] = NVF_RMREAD_FN_NAMES;
	static const char *const cls_names[NVF_NCLASS] = NVF_RMREAD_CLASS_NAMES;
	static const char *const audited[] = NVF_RMREAD_AUDITED_TAGS;
	const char *layout = NULL, *outpath = NULL, *names[NVF_NFN + 1 + NVF_NCLASS];
	char classdef_names[NVF_NCLASS][64], why[512];
	unsigned long long start = 0, length = 0, chunk = NVF_RMREAD_DEFAULT_CHUNK;
	int info_only = 0, have_s = 0, have_b = 0, i, n, dev, rd, out = -1, rc = 0, top;
	__u64 addrs[NVF_NFN + 1 + NVF_NCLASS];
	struct nvf_layout_file lf;
	struct nvf_rmread_setup *s;
	struct nvf_rmread_info inf;
	struct nvf_pci wanted;
	const char *gpu_pci = NULL;
	nv_ioctl_card_info_t cards[NV_MAX_DEVICES];
	nv_ioctl_register_fd_t reg;
	NvU32 gpu_id, minor;
	int selected;
	NV0000_CTRL_GPU_GET_ID_INFO_V2_PARAMS idinfo;
	NvHandle hC, hD, hS, hM;
	NV0000_ALLOC_PARAMETERS rootp;
	NV0080_ALLOC_PARAMETERS devp;
	NV2080_ALLOC_PARAMETERS subp;
	NV_PHYSICAL_MEMORY_ALLOCATION_PARAMS pm;
	char devpath[64];
	unsigned long long done = 0, cur;
	double t0;
	void *buf;

	setvbuf(stdout, NULL, _IOLBF, 0);	/* line by line through a pipe too: the session tees it to a log */
	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--layout") && i + 1 < argc)
			layout = argv[++i];
		else if (!strcmp(argv[i], "--gpu-pci") && i + 1 < argc) {
			if (gpu_pci) die(1, "--gpu-pci must appear once");
			gpu_pci = argv[++i];
			if (nvf_pci_parse(gpu_pci, &wanted))
				die(1, "--gpu-pci: expected DOMAIN:BUS:SLOT.FUNCTION (4 or 8 hex domain digits)");
		}
		else if (!strcmp(argv[i], "-s") && i + 1 < argc)
			start = num(argv[++i], "-s"), have_s = 1;
		else if (!strcmp(argv[i], "-b") && i + 1 < argc)
			length = num(argv[++i], "-b"), have_b = 1;
		else if (!strcmp(argv[i], "-o") && i + 1 < argc)
			outpath = argv[++i];
		else if (!strcmp(argv[i], "--chunk") && i + 1 < argc)
			chunk = num(argv[++i], "--chunk");
		else if (!strcmp(argv[i], "--info"))
			info_only = 1;
		else
			usage(argv[0]);
	}
	if (!layout || (info_only ? (have_s || have_b || outpath) : (!have_s || !have_b || !outpath)))
		usage(argv[0]);

	/* 1. the tag this tool was built for, the layout, and the loaded driver they are for */
	for (i = 0; i < (int)(sizeof(audited) / sizeof(audited[0])) && strcmp(audited[i], NV_VERSION_STRING); i++)
		;
	if (i == (int)(sizeof(audited) / sizeof(audited[0])))
		die(1, "built for %s, whose RM calls were not audited (see README.md)", NV_VERSION_STRING);
	if (getenv("NVF_RMREAD_TEST_PROC"))
		fprintf(stderr, "nvf-rmread: TEST: /proc read from %s\n", getenv("NVF_RMREAD_TEST_PROC"));
	if (nvf_layout_read(layout, &lf, why, sizeof(why)))
		die(1, "layout refused: %s", why);
	if (strcmp(lf.tag, NV_VERSION_STRING))
		die(1, "the layout is for %s; this tool was built with %s's headers", lf.tag, NV_VERSION_STRING);
	check_driver(&lf);
	if (!lf.t.rm_page_size || (lf.t.rm_page_size & (lf.t.rm_page_size - 1)))
		die(1, "the layout's RM_PAGE_SIZE 0x%llx is not a power of two", (unsigned long long)lf.t.rm_page_size);
	if (!info_only) {
		if (!length || start + length < start)
			die(1, "-s 0x%llx -b 0x%llx is not a range", start, length);
		if (start % lf.t.rm_page_size || length % lf.t.rm_page_size || !chunk ||
		    chunk % lf.t.rm_page_size || chunk > NVF_RMREAD_MAX_CHUNK)
			die(1, "-s, -b and --chunk must be multiples of RM_PAGE_SIZE 0x%llx (chunk at most 0x%x)",
			    (unsigned long long)lf.t.rm_page_size, NVF_RMREAD_MAX_CHUNK);
	}
	printf("layout %s: tag %s, profile %s, isf %.16s, rm_tables %.16s\n", layout, lf.tag, lf.profile,
	       lf.isf_sha256, lf.rm_tables_sha256);

	/* 2. RM's symbols */
	n = 0;
	for (i = 0; i < NVF_NFN; i++)
		names[n++] = fn_names[i];
	names[n++] = NVF_RMREAD_SYS_NAME;
	for (i = 0; i < NVF_NCLASS; i++) {
		snprintf(classdef_names[i], sizeof(classdef_names[i]), "%s%s", NVF_RMREAD_CLASSDEF_PREFIX, cls_names[i]);
		names[n++] = classdef_names[i];
	}
	resolve(names, n, addrs);
	if (getenv("NVF_RMREAD_TEST_PROC")) {
		printf("TEST: %d symbols resolved; stopped before /dev/nvidiactl\n", n);
		return 0;
	}

	/* 3. the tool's RM client and its framebuffer allocation (nvfbce_test's sequence) */
	hC = 0xCE100000u;
	hD = hC + 1;
	hS = hC + 2;
	hM = hC + 3;
	if ((unsigned long long)hM >= lf.t.rs_unique_base && hC < lf.t.rs_unique_base + lf.t.rs_unique_range)
		die(1, "the tool's handles 0x%x..0x%x meet RM's own range [0x%llx, +0x%llx)", hC, hM,
		    (unsigned long long)lf.t.rs_unique_base, (unsigned long long)lf.t.rs_unique_range);
	ctl = open("/dev/nvidiactl", O_RDWR | O_CLOEXEC);
	if (ctl < 0)
		die(1, "/dev/nvidiactl: %s", strerror(errno));
	memset(cards, 0, sizeof(cards));
	if (ioctl(ctl, _IOWR(NV_IOCTL_MAGIC, NV_ESC_CARD_INFO, cards), cards) < 0)
		die(1, "CARD_INFO: %s", strerror(errno));
	selected = nvf_select_gpu(cards, NV_MAX_DEVICES, gpu_pci ? &wanted : NULL, why, sizeof(why));
	if (selected < 0) die(1, "%s", why);
	minor = cards[selected].minor_number;
	gpu_id = cards[selected].gpu_id;
	if (ioctl(ctl, _IOC(_IOC_READ | _IOC_WRITE, NV_IOCTL_MAGIC, NV_ESC_ATTACH_GPUS_TO_FD, sizeof(gpu_id)),
		  &gpu_id) < 0)
		die(1, "ATTACH_GPUS_TO_FD: %s", strerror(errno));
	snprintf(devpath, sizeof(devpath), "/dev/nvidia%u", minor);
	dev = open(devpath, O_RDWR | O_CLOEXEC);
	if (dev < 0)
		die(1, "%s: %s", devpath, strerror(errno));
	memset(&reg, 0, sizeof(reg));
	reg.ctl_fd = ctl;
	if (ioctl(dev, _IOWR(NV_IOCTL_MAGIC, NV_ESC_REGISTER_FD, nv_ioctl_register_fd_t), &reg) < 0)
		fprintf(stderr, "nvf-rmread: REGISTER_FD on %s: %s (tier 3 does not use the device fd; going on, as "
			"nvfbce did)\n", devpath, strerror(errno));
	memset(&rootp, 0, sizeof(rootp));
	rootp.hClient = hC;
	rootp.processID = (NvU32)getpid();
	snprintf(rootp.processName, sizeof(rootp.processName), "nvf-rmread");
	rm_alloc(hC, hC, hC, NV01_ROOT, &rootp, sizeof(rootp), "NV01_ROOT");
	gpu_instances(hC, gpu_id, &idinfo);
	memset(&devp, 0, sizeof(devp));
	devp.deviceId = idinfo.deviceInstance;
	rm_alloc(hC, hC, hD, NV01_DEVICE_0, &devp, sizeof(devp), "NV01_DEVICE_0");
	memset(&subp, 0, sizeof(subp));
	subp.subDeviceId = idinfo.subDeviceInstance;
	rm_alloc(hC, hD, hS, NV20_SUBDEVICE_0, &subp, sizeof(subp), "NV20_SUBDEVICE_0");
	memset(&pm, 0, sizeof(pm));
	pm.format = (NvU32)lf.t.pte_kind_pitch;
	pm.pageSize = lf.t.rm_page_size_huge;
	rm_alloc(hC, hD, hM, NV01_MEMORY_LOCAL_PHYSICAL, &pm, sizeof(pm), "NV01_MEMORY_LOCAL_PHYSICAL");
	printf("memSize 0x%llx (%.2f GiB)\n", (unsigned long long)pm.memSize, pm.memSize / (double)(1ull << 30));

	/* 4. the module */
	rd = open("/dev/" NVF_RMREAD_DEVICE, O_RDWR | O_CLOEXEC);
	if (rd < 0)
		die(1, "/dev/%s: %s (is nvf_rmread.ko loaded?)", NVF_RMREAD_DEVICE, strerror(errno));
	s = calloc(1, sizeof(*s));
	if (!s)
		die(1, "out of memory");
	s->uapi = NVF_RMREAD_UAPI;
	s->nvidiactl_fd = ctl;
	s->hClient = hC;
	s->hMemory = hM;
	s->gpu_id = gpu_id;
	for (i = 0; i < NVF_NFN; i++)
		s->fn[i] = addrs[i];
	s->g_pSys = addrs[NVF_NFN];
	for (i = 0; i < NVF_NCLASS; i++)
		s->classdef[i] = addrs[NVF_NFN + 1 + i];
	s->fb_size = pm.memSize;
	s->read_end = info_only ? pm.memSize : start + length;
	s->l = lf.l;
	if (ioctl(rd, NVF_RMREAD_IOC_SETUP, s) < 0)
		die(1, "SETUP refused (%s): %s", strerror(errno), s->why[0] ? s->why : "no reason given");
	memset(&inf, 0, sizeof(inf));
	if (ioctl(rd, NVF_RMREAD_IOC_INFO, &inf) < 0)
		die(1, "INFO: %s", strerror(errno));
	if (inf.gpu_id != gpu_id)
		die(1, "INFO: verified GPU id 0x%x differs from selected card 0x%x", inf.gpu_id, gpu_id);
	printf("gpu: pci %04x:%02x:%02x.%x, id 0x%x, minor %u, device %u, subdevice %u, verified 0x%x\n",
	       cards[selected].pci_info.domain, cards[selected].pci_info.bus, cards[selected].pci_info.slot,
	       cards[selected].pci_info.function, gpu_id, minor, idinfo.deviceInstance, idinfo.subDeviceInstance, inf.gpu_id);
	printf("setup: owner %s, descriptor [0x%llx, +0x%llx), end 0x%llx, fbTotalMemSizeMb %llu, %u GPU(s), IBT %s, "
	       "CeUtils present\n", inf.owner, (unsigned long long)inf.desc_base, (unsigned long long)inf.fb_size,
	       (unsigned long long)inf.read_end, (unsigned long long)inf.fb_total_mb, inf.ngpus,
	       inf.ibt ? "on" : "off");
	for (i = 0; i < (int)inf.nregions && i < NVF_RMREAD_MAX_REGIONS; i++)
		printf("  region %d: [0x%09llx, 0x%09llx) rsvd %u protected %u\n", i,
		       (unsigned long long)inf.region_base[i], (unsigned long long)inf.region_limit[i] + 1,
		       inf.region_rsvd[i], inf.region_protected[i]);
	for (top = (int)inf.nregions; top > 0 && inf.region_rsvd[top - 1]; top--)
		;
	if (top < (int)inf.nregions)
		printf("top reserved run from 0x%llx (regions %d-%u): the session's first-boot bound, rule (i)\n",
		       (unsigned long long)inf.region_base[top], top, inf.nregions - 1);
	else
		printf("no reserved region at the top of the table\n");
	if (info_only)
		goto cleanup;
	if (start < inf.desc_base)
		die(1, "-s 0x%llx lies below the descriptor's start 0x%llx", start, (unsigned long long)inf.desc_base);

	/* 5. the reads */
	out = open(outpath, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (out < 0)
		die(1, "%s: %s", outpath, strerror(errno));
	buf = aligned_alloc(4096, NVF_RMREAD_MAX_CHUNK);
	if (!buf)
		die(1, "out of memory");
	t0 = now();
	cur = chunk;
	while (done < length) {
		struct nvf_rmread_read r;
		unsigned long long want = length - done < cur ? length - done : cur;
		size_t w = 0;

		memset(&r, 0, sizeof(r));
		r.phys = start + done;
		r.size = want;
		r.buf = (__u64)(uintptr_t)buf;
		if (ioctl(rd, NVF_RMREAD_IOC_READ, &r) < 0) {
			if (r.rm_status == NV_ERR_NO_MEMORY && cur > lf.t.rm_page_size) {
				cur = cur / 2 < lf.t.rm_page_size ? lf.t.rm_page_size : cur / 2;
				cur -= cur % lf.t.rm_page_size;
				fprintf(stderr, "nvf-rmread: NV_ERR_NO_MEMORY at 0x%llx: chunk now 0x%llx\n",
					(unsigned long long)r.phys, cur);
				continue;
			}
			fprintf(stderr, "nvf-rmread: READ [0x%llx, +0x%llx) failed (%s, NV_STATUS 0x%x): %s\n",
				(unsigned long long)r.phys, want, strerror(errno), r.rm_status,
				r.why[0] ? r.why : "no reason given");
			rc = 2;
			break;
		}
		while (w < want) {
			ssize_t k = write(out, (char *)buf + w, want - w);

			if (k <= 0) {
				fprintf(stderr, "nvf-rmread: write %s: %s\n", outpath, strerror(errno));
				rc = 2;
				break;
			}
			w += (size_t)k;
		}
		if (rc)
			break;
		done += want;
		if (done % (1ull << 30) < want || done == length)
			printf("  0x%llx / 0x%llx\n", done, length);
	}
	if (fsync(out)) {
		fprintf(stderr, "nvf-rmread: fsync %s: %s\n", outpath, strerror(errno));
		rc = 2;
	}
	if (close(out)) {
		fprintf(stderr, "nvf-rmread: %s: %s\n", outpath, strerror(errno));
		rc = 2;
	}
	printf("read [0x%llx, 0x%llx): 0x%llx of 0x%llx bytes in %.1f s (%.1f MiB/s)%s\n", start, start + length, done,
	       length, now() - t0, done / (double)MIB / (now() - t0 > 0 ? now() - t0 : 1), rc ? "; STOPPED" : "");
	free(buf);

cleanup:
	close(rd);                      /* the module lets go of nvidiactl first */
	rm_free(hC, hC, hC);            /* then the client and everything under it */
	close(dev);
	close(ctl);
	free(s);
	return rc;
}
