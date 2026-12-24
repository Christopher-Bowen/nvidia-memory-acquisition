// SPDX-License-Identifier: GPL-2.0
/*
 * nvf_rmread.ko -- framebuffer reads through RM's own memmgrMemRead_IMPL on an unmodified nvidia.ko
 * (Stage 4 PR 4-2b-2; the repo's copy of nvfbce's tier 3, docs/AUDIT_2026-10-26_NVFBCE.md).
 *
 * memmgrMemRead_IMPL(pMemoryManager, &surface, buf, size, TRANSFER_FLAGS_PREFER_CE) copies from a framebuffer
 * descriptor with the copy engine (RM's CeUtils) into a sysmem staging buffer RM allocates, then into `buf`. The
 * descriptor is the tool's own NV01_MEMORY_LOCAL_PHYSICAL allocation, which RM describes as the whole framebuffer
 * from heapBase (phys_mem.c). With no CeUtils RM silently copies through the CPU instead, so the module refuses a
 * GPU whose MemoryManager.pCeUtils is NULL; which path RM took is not observable, and the session's throughput floor
 * is the check for it.
 *
 * What the module compiles in: its interface with RM, the names of the RM functions and objects it uses and the
 * signatures it calls the functions with (nvf_rmread_uapi.h; read from source at the audited tags). What it does not:
 * any RM layout or value. Every offset, size and constant comes from the tool's layout (the profile's ISF and
 * generated tables), every address from /proc/kallsyms through the tool.
 *
 * SETUP checks, before any RM call:
 *   - the tool's /dev/nvidiactl belongs to the module "nvidia"; the module holds that file until its own release,
 *     which pins nvidia.ko (the open file holds a reference on its fops' owner; __symbol_get of nvidia's non-GPL
 *     exports fails since Linux 6.6) and keeps the tool's RM client alive until after the module's last call
 *   - each address is the named symbol, at offset 0, in that module (sprint_symbol), functions in its text
 *   - under kernel IBT, each RM function starts with ENDBR64 (the module calls them indirectly)
 *   - the layout's bounds (nvf_layout_check)
 * then, under RM's API lock (WRITE, RM_LOCK_MODULES_MEM) and all GPU locks, the order RM asserts
 * (rmapiLockAcquire refuses a thread holding GPU locks), the chase of nvf_rmread_chase.h, whose every NVOC object is
 * identified by its RTTI (which must lie in nvidia.ko), and that the session's end lies inside the descriptor.
 *
 * READ checks the range (inside [descriptor start, end), clear of every bProtected region), then under the same
 * locks runs the chase again and compares it with SETUP's, so nothing RM freed or moved since is used, and calls
 * memmgrMemRead_IMPL once. A failed read is returned with RM's status; the module never fills a range with zeroes and
 * never retries. One open at a time.
 */
#include <linux/atomic.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/memory_hotplug.h>
#include <linux/ioport.h>
#include <asm/io.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/vmalloc.h>
#ifdef CONFIG_X86_KERNEL_IBT
#include <asm/cpufeature.h>
#include <asm/ibt.h>
#endif

#include "nvf_rmread_uapi.h"
#include "nvf_rmread_chase.h"

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 4, 0)
#error "nvf_rmread needs Linux 6.4 or later (struct module's mem[] and within_module_mem_type)"
#endif

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("nvf-rmread: framebuffer reads through RM's memmgrMemRead");

/* RM's signatures at the audited tags (NV_STATUS and NvU32 are u32, NvBool u8, NvHandle u32) */
typedef u32 (*fn_memread_t)(void *pMemoryManager, void *pTransferSurface, void *pBuf, u64 size, u32 flags);
typedef u32 (*fn_getref_t)(u32 hClient, u32 hObject, void **ppResourceRef);
typedef u32 (*fn_lockacq_t)(u32 flags, u32 module);
typedef void (*fn_apirel_t)(void);
typedef u32 (*fn_gpurel_t)(u32 flags, void *pDpcGpu);
typedef u8 (*fn_owner_t)(void);

static const char *const fn_names[NVF_NFN] = NVF_RMREAD_FN_NAMES;

static struct {
	struct mutex lock;
	bool configured;
	struct file *ctl;               /* the tool's /dev/nvidiactl, held from SETUP to release */
	struct module *owner;           /* its fops' owner: nvidia.ko */
	struct nvf_rmread_setup s;
	struct nvf_chase_out o;
	void *bounce;                   /* NVF_RMREAD_MAX_CHUNK bytes */
	u32 ibt;
	fn_memread_t memread;
	fn_getref_t getref;
	fn_lockacq_t apiacq, gpuacq;
	fn_apirel_t apirel;
	fn_gpurel_t gpurel;
	fn_owner_t apiowner, gpuowner;
	char sym[KSYM_SYMBOL_LEN];
} g;

static atomic_t g_open = ATOMIC_INIT(0);

static int kread(void *ctx, __u64 addr, void *dst, __u32 len)
{
	return copy_from_kernel_nofault(dst, (const void *)(uintptr_t)addr, len) ? -EFAULT : 0;
}

#include "nvf_rmread_kernel_ram.h"

static int kin_module(void *ctx, __u64 addr, __u32 len)
{
	return len && addr + len > addr && within_module_core(addr, g.owner) &&
	       within_module_core(addr + len - 1, g.owner) ? 0 : -ENOENT;
}

/* `addr` is `name` + 0 in g.owner, in its text when `text` */
static int sym_check(u64 addr, const char *name, bool text, char *why)
{
	size_t n = strlen(name), m;
	char tail[MODULE_NAME_LEN + 4];

	if (!addr)
		return nvf_fail(why, -EINVAL, "%s: no address", name);
	if (text ? !within_module_mem_type(addr, g.owner, MOD_TEXT) : !within_module_core(addr, g.owner))
		return nvf_fail(why, -EINVAL, "%s at %#llx is not in %s's %s", name, NVF_X(addr), g.owner->name,
				text ? "text" : "core memory");
	sprint_symbol(g.sym, (unsigned long)addr);
	snprintf(tail, sizeof(tail), " [%s]", g.owner->name);
	m = strlen(g.sym);
	if (strncmp(g.sym, name, n) || strncmp(g.sym + n, "+0x0/", 5) || m < strlen(tail) ||
	    strcmp(g.sym + m - strlen(tail), tail))
		return nvf_fail(why, -EINVAL, "%#llx is %s, not %s+0x0 in [%s]", NVF_X(addr), g.sym, name, g.owner->name);
	return 0;
}

static int ibt_check(u64 fn, const char *name, char *why)
{
#ifdef CONFIG_X86_KERNEL_IBT
	u32 insn;

	if (!cpu_feature_enabled(X86_FEATURE_IBT))
		return 0;
	g.ibt = 1;
	if (copy_from_kernel_nofault(&insn, (const void *)(uintptr_t)fn, sizeof(insn)))
		return nvf_fail(why, -EFAULT, "%s: its first instruction does not read", name);
	if (insn != gen_endbr())
		return nvf_fail(why, -EPERM, "%s does not start with ENDBR64 (%#x): an indirect call would fault under "
				"kernel IBT", name, insn);
#endif
	return 0;
}

static void drop(void)
{
	g.configured = false;
	vfree(g.bounce);
	g.bounce = NULL;
	if (g.ctl)
		fput(g.ctl);
	g.ctl = NULL;
	g.owner = NULL;
	g.memread = NULL;
	g.getref = NULL;
	g.apiacq = g.gpuacq = NULL;
	g.apirel = NULL;
	g.gpurel = NULL;
	g.apiowner = g.gpuowner = NULL;
	memset(&g.o, 0, sizeof(g.o));
}

/* RM's API lock, then all GPU locks; on success the caller releases with rm_unlock() */
static int rm_lock(const struct nvf_rmread_layout *l, char *why)
{
	u32 st = g.apiacq(l->rmapi_lock_flags_write, l->rm_lock_modules_mem);

	if (st)
		return nvf_fail(why, -EBUSY, "rmapiLockAcquire: NV_STATUS %#x", st);
	st = g.gpuacq(l->gpus_lock_flags_none, l->rm_lock_modules_mem);
	if (st) {
		g.apirel();
		return nvf_fail(why, -EBUSY, "rmGpuLocksAcquire: NV_STATUS %#x", st);
	}
	if (!g.apiowner() || !g.gpuowner()) {
		g.gpurel(l->gpus_lock_flags_none, NULL);
		g.apirel();
		return nvf_fail(why, -EDEADLK, "RM does not report this thread as the owner of its API and GPU locks");
	}
	return 0;
}

static void rm_unlock(const struct nvf_rmread_layout *l, u64 objgpu)
{
	g.gpurel(l->gpus_lock_flags_none, (void *)(uintptr_t)objgpu);
	g.apirel();
}

/* under RM's locks: the tool's resource and the chase from it */
static int chase_locked(struct nvf_chase_out *o, char *why)
{
	struct nvf_chase_mem m = { .read = kread, .in_module = kin_module, .in_ram = kin_ram, .read_ram = kread_ram };
	struct nvf_chase_in in;
	void *ref = NULL;
	u32 st;

	memset(&in, 0, sizeof(in));
	in.l = &g.s.l;
	in.g_pSys = g.s.g_pSys;
	memcpy(in.classdef, g.s.classdef, sizeof(in.classdef));
	in.fb_size = g.s.fb_size;
	in.gpu_id = g.s.gpu_id;
	st = g.getref(g.s.hClient, g.s.hMemory, &ref);
	if (st || !ref)
		return nvf_fail(why, -ENOENT, "serverutilGetResourceRef(%#x, %#x): NV_STATUS %#x", g.s.hClient,
				g.s.hMemory, st);
	in.resref = (uintptr_t)ref;
	return nvf_chase(&m, &in, o, why);
}

static long do_setup(struct nvf_rmread_setup __user *u)
{
	char why[NVF_WHY_LEN] = "";
	struct nvf_chase_out *o;
	char name[64];
	struct file *ctl;
	struct module *owner;
	int rc, i;

	o = kmalloc(sizeof(*o), GFP_KERNEL);
	if (!o)
		return -ENOMEM;
	mutex_lock(&g.lock);
	if (g.configured) {
		rc = nvf_fail(why, -EBUSY, "configured already: close the device and open it again");
		goto out;
	}
	if (copy_from_user(&g.s, u, sizeof(g.s))) {
		rc = -EFAULT;
		goto out_clear;
	}
	if (g.s.uapi != NVF_RMREAD_UAPI) {
		rc = nvf_fail(why, -EPROTO, "uapi %u, the module's %u", g.s.uapi, NVF_RMREAD_UAPI);
		goto out_clear;
	}
	ctl = fget(g.s.nvidiactl_fd);
	if (!ctl) {
		rc = nvf_fail(why, -EBADF, "fd %d is not open", g.s.nvidiactl_fd);
		goto out_clear;
	}
	owner = ctl->f_op ? ctl->f_op->owner : NULL;
	if (!owner || strcmp(owner->name, NVF_RMREAD_OWNER)) {
		fput(ctl);
		rc = nvf_fail(why, -ENODEV, "fd %d is not a file of the module %s", g.s.nvidiactl_fd, NVF_RMREAD_OWNER);
		goto out_clear;
	}
	g.ctl = ctl;
	g.owner = owner;
	g.ibt = 0;
	for (i = 0; i < NVF_NFN; i++) {
		rc = sym_check(g.s.fn[i], fn_names[i], true, why);
		if (!rc)
			rc = ibt_check(g.s.fn[i], fn_names[i], why);
		if (rc)
			goto out_drop;
	}
	rc = sym_check(g.s.g_pSys, NVF_RMREAD_SYS_NAME, false, why);
	if (rc)
		goto out_drop;
	for (i = 0; i < NVF_NCLASS; i++) {
		snprintf(name, sizeof(name), "%s%s", NVF_RMREAD_CLASSDEF_PREFIX, nvf_class_name[i]);
		rc = sym_check(g.s.classdef[i], name, false, why);
		if (rc)
			goto out_drop;
	}
	rc = nvf_layout_check(&g.s.l, why);
	if (rc)
		goto out_drop;
	g.memread = (fn_memread_t)(uintptr_t)g.s.fn[NVF_FN_MEMREAD];
	g.getref = (fn_getref_t)(uintptr_t)g.s.fn[NVF_FN_GETREF];
	g.apiacq = (fn_lockacq_t)(uintptr_t)g.s.fn[NVF_FN_APILOCK_ACQ];
	g.apirel = (fn_apirel_t)(uintptr_t)g.s.fn[NVF_FN_APILOCK_REL];
	g.apiowner = (fn_owner_t)(uintptr_t)g.s.fn[NVF_FN_APILOCK_OWNER];
	g.gpuacq = (fn_lockacq_t)(uintptr_t)g.s.fn[NVF_FN_GPULOCK_ACQ];
	g.gpurel = (fn_gpurel_t)(uintptr_t)g.s.fn[NVF_FN_GPULOCK_REL];
	g.gpuowner = (fn_owner_t)(uintptr_t)g.s.fn[NVF_FN_GPULOCK_OWNER];
	g.bounce = vmalloc(NVF_RMREAD_MAX_CHUNK);
	if (!g.bounce) {
		rc = nvf_fail(why, -ENOMEM, "no %u-byte buffer", NVF_RMREAD_MAX_CHUNK);
		goto out_drop;
	}
	rc = rm_lock(&g.s.l, why);
	if (rc)
		goto out_drop;
	rc = chase_locked(o, why);
	rm_unlock(&g.s.l, rc ? 0 : o->objgpu);
	if (!rc)
		rc = nvf_setup_check(o, g.s.read_end, why);
	if (rc)
		goto out_drop;
	g.o = *o;
	g.configured = true;
	pr_info("nvf_rmread: configured: descriptor [%#llx, +%#llx), end %#llx, %u FB regions, %u GPU(s)%s\n",
		NVF_X(o->desc_base), NVF_X(o->fb_size), NVF_X(g.s.read_end), o->nregions, o->ngpus,
		g.ibt ? ", IBT on" : "");
	goto out;

out_drop:
	drop();
out_clear:
	if (!g.configured)
		memset(&g.s, 0, sizeof(g.s));
out:
	if (why[0])
		pr_err("nvf_rmread: SETUP refused: %s\n", why);
	mutex_unlock(&g.lock);
	kfree(o);
	if (copy_to_user(u->why, why, sizeof(why)))
		return -EFAULT;
	return rc;
}

static long do_info(struct nvf_rmread_info __user *u)
{
	struct nvf_rmread_info *i;
	long rc = 0;

	i = kzalloc(sizeof(*i), GFP_KERNEL);
	if (!i)
		return -ENOMEM;
	mutex_lock(&g.lock);
	if (!g.configured) {
		rc = -ENXIO;
	} else {
		i->objsys = g.o.objsys;
		i->gpumgr = g.o.gpumgr;
		i->objgpu = g.o.objgpu;
		i->memmgr = g.o.memmgr;
		i->ceutils = g.o.ceutils;
		i->physmem = g.o.physmem;
		i->memdesc = g.o.memdesc;
		i->fb_size = g.o.fb_size;
		i->desc_base = g.o.desc_base;
		i->read_end = g.s.read_end;
		i->fb_total_mb = g.o.fb_total_mb;
		i->ngpus = g.o.ngpus;
		i->gpu_id = g.o.gpu_id;
		i->nregions = g.o.nregions;
		memcpy(i->region_base, g.o.region_base, sizeof(i->region_base));
		memcpy(i->region_limit, g.o.region_limit, sizeof(i->region_limit));
		memcpy(i->region_rsvd, g.o.region_rsvd, sizeof(i->region_rsvd));
		memcpy(i->region_protected, g.o.region_protected, sizeof(i->region_protected));
		i->ibt = g.ibt;
		strscpy(i->owner, g.owner->name, sizeof(i->owner));
	}
	mutex_unlock(&g.lock);
	if (!rc && copy_to_user(u, i, sizeof(*i)))
		rc = -EFAULT;
	kfree(i);
	return rc;
}

static long do_read(struct nvf_rmread_read __user *u)
{
	struct nvf_rmread_read r;
	struct nvf_chase_out *o;
	char why[NVF_WHY_LEN] = "";
	u8 ts[NVF_RMREAD_MAX_TS] __aligned(8);
	u64 off = 0;
	const struct nvf_rmread_layout *l = &g.s.l;
	long rc;

	if (copy_from_user(&r, u, sizeof(r)))
		return -EFAULT;
	r.rm_status = NVF_RMREAD_NOT_CALLED;
	o = kmalloc(sizeof(*o), GFP_KERNEL);
	if (!o)
		return -ENOMEM;
	mutex_lock(&g.lock);
	if (!g.configured) {
		rc = nvf_fail(why, -ENXIO, "not configured");
		goto out;
	}
	rc = nvf_read_check(&g.o, g.s.read_end, r.phys, r.size, &off, why);
	if (rc)
		goto out;
	rc = rm_lock(l, why);
	if (rc)
		goto out;
	rc = chase_locked(o, why);
	if (!rc)
		rc = nvf_same(&g.o, o, why);
	if (!rc) {
		memset(ts, 0, sizeof(ts));      /* RM reads the first ts_size bytes: its mapping fields stay 0 */
		memcpy(ts + l->ts_pmemdesc, &o->memdesc, 8);
		memcpy(ts + l->ts_offset, &off, 8);
		r.rm_status = g.memread((void *)(uintptr_t)o->memmgr, ts, g.bounce, r.size, l->transfer_flags_prefer_ce);
	}
	rm_unlock(l, g.o.objgpu);
	if (rc)
		goto out;
	if (r.rm_status) {
		rc = nvf_fail(why, -EIO, "memmgrMemRead_IMPL [%#llx, +%#llx): NV_STATUS %#x", NVF_X(r.phys),
			      NVF_X(r.size), r.rm_status);
		goto out;
	}
	if (copy_to_user((void __user *)(uintptr_t)r.buf, g.bounce, r.size))
		rc = nvf_fail(why, -EFAULT, "the destination buffer does not take %#llx bytes", NVF_X(r.size));
out:
	if (why[0])
		pr_err("nvf_rmread: READ refused: %s\n", why);
	mutex_unlock(&g.lock);
	kfree(o);
	memcpy(r.why, why, sizeof(r.why));
	if (copy_to_user(u, &r, sizeof(r)))
		return -EFAULT;
	return rc;
}

static long nvf_ioctl(struct file *f, unsigned int cmd, unsigned long arg)
{
	switch (cmd) {
	case NVF_RMREAD_IOC_SETUP:
		return do_setup((struct nvf_rmread_setup __user *)arg);
	case NVF_RMREAD_IOC_INFO:
		return do_info((struct nvf_rmread_info __user *)arg);
	case NVF_RMREAD_IOC_READ:
		return do_read((struct nvf_rmread_read __user *)arg);
	}
	return -ENOTTY;
}

static int nvf_open(struct inode *ino, struct file *f)
{
	if (atomic_cmpxchg(&g_open, 0, 1) != 0)
		return -EBUSY;
	return 0;
}

static int nvf_release(struct inode *ino, struct file *f)
{
	mutex_lock(&g.lock);
	drop();
	memset(&g.s, 0, sizeof(g.s));
	mutex_unlock(&g.lock);
	atomic_set(&g_open, 0);
	return 0;
}

static const struct file_operations nvf_fops = {
	.owner = THIS_MODULE,
	.open = nvf_open,
	.release = nvf_release,
	.unlocked_ioctl = nvf_ioctl,
};

static struct miscdevice nvf_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = NVF_RMREAD_DEVICE,
	.fops = &nvf_fops,
	.mode = 0600,
};

static int __init nvf_init(void)
{
	BUILD_BUG_ON(sizeof(struct nvf_rmread_layout) % 8);
	BUILD_BUG_ON(NVF_RMREAD_MAX_TS % 8);
	mutex_init(&g.lock);
	return misc_register(&nvf_dev);
}

static void __exit nvf_exit(void)
{
	misc_deregister(&nvf_dev);
	mutex_lock(&g.lock);
	drop();
	mutex_unlock(&g.lock);
}

module_init(nvf_init);
module_exit(nvf_exit);
