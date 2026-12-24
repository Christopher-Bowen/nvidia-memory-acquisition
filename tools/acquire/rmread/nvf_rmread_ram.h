/* SPDX-License-Identifier: GPL-2.0 */
/* Page-by-page RAM policy shared by the kernel adapter and the userspace harness.
 * Neither callback reads the candidate object's contents. A mapped page alone
 * does not prove RAM: its physical backing must pass ram_page as well. */
#ifndef NVF_RMREAD_RAM_H
#define NVF_RMREAD_RAM_H

struct nvf_ram_ops {
	int (*translate)(void *ctx, __u64 va, __u64 *pa);
	int (*ram_page)(void *ctx, __u64 pa);
	void *ctx;
	int (*copy_page)(void *ctx, __u64 pa, __u32 offset, void *dst, __u32 len);
};

static int nvf_ram_range(const struct nvf_ram_ops *ops, __u64 addr, __u32 len, __u64 page_size)
{
	__u64 page, last, pa;

	if (!addr || !len || addr + len - 1 < addr || !page_size || (page_size & (page_size - 1)) ||
		!ops || !ops->translate || !ops->ram_page)
		return -EFAULT;
	page = addr & ~(page_size - 1);
	last = (addr + len - 1) & ~(page_size - 1);
	for (;;) {
		if (ops->translate(ops->ctx, page, &pa) || (pa & (page_size - 1)) || ops->ram_page(ops->ctx, pa))
			return -EFAULT;
		if (page == last)
			return 0;
		page += page_size;
	}
}
/* Resolve and classify again at copy time; copy_page receives the checked PFN,
 * never the original virtual address, so vmalloc reuse cannot redirect the copy. */
static int nvf_ram_read(const struct nvf_ram_ops *ops, __u64 addr, void *dst, __u32 len, __u32 page_size)
{
	unsigned char *out = dst;
	__u64 page, pa;
	__u32 offset, take;

	if (!ops || !ops->copy_page || nvf_ram_range(ops, addr, len, page_size))
		return -EFAULT;
	while (len) {
		page = addr & ~((__u64)page_size - 1);
		offset = addr - page;
		take = page_size - offset;
		if (take > len)
			take = len;
		if (ops->translate(ops->ctx, page, &pa) || (pa & (page_size - 1)) ||
			ops->ram_page(ops->ctx, pa) || ops->copy_page(ops->ctx, pa, offset, out, take))
			return -EFAULT;
		len -= take;
		addr += take;
		out += take;
	}
	return 0;
}
#endif
