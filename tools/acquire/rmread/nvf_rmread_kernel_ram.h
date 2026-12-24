/* SPDX-License-Identifier: GPL-2.0 */
/* Linux adapter. Tests compile these exact functions with controlled kernel-API
 * stubs; the real functions are also compiled by Kbuild, never loaded by tests. */
#ifndef NVF_RMREAD_KERNEL_RAM_H
#define NVF_RMREAD_KERNEL_RAM_H
#if defined(__KERNEL__) && (!defined(CONFIG_X86_64) || !defined(CONFIG_SPARSEMEM_VMEMMAP))
#error "nvf-rmread RAM guard requires x86-64 with SPARSEMEM_VMEMMAP"
#endif

static int kram_translate(void *ctx, __u64 va, __u64 *pa)
{
	unsigned long a = (unsigned long)va;
	struct page *page;

	/* K-2: HMM can raise high_memory beyond VMALLOC_START. Test vmalloc first. */
	if (is_vmalloc_addr((void *)a)) {
		page = vmalloc_to_page((void *)a);
		if (!page)
			return -EFAULT;
		*pa = page_to_phys(page);
		return 0;
	}
	if (a >= PAGE_OFFSET && a < (unsigned long)high_memory && virt_addr_valid((void *)a)) {
		*pa = virt_to_phys((void *)a);
		return 0;
	}
	return -EFAULT;
}

static struct page *kram_checked_page(__u64 pa)
{
	struct page *page;

	if (region_intersects(pa, PAGE_SIZE, IORESOURCE_SYSTEM_RAM, IORES_DESC_NONE) != REGION_INTERSECTS)
		return NULL;
	/* K-4: obtain initialized, online memmap before reading any page flags. */
	page = pfn_to_online_page(PHYS_PFN(pa));
	if (!page || PageReserved(page) || is_zone_device_page(page) ||
		is_page_hwpoison(page) || PageOffline(page))
		return NULL;
	return page;
}

static int kram_page(void *ctx, __u64 pa)
{
	return kram_checked_page(pa) ? 0 : -EFAULT;
}

static int kcopy_page(void *ctx, __u64 pa, __u32 offset, void *dst, __u32 len)
{
	struct page *page = kram_checked_page(pa);
	void *base;

	if (!page || offset >= PAGE_SIZE || len > PAGE_SIZE - offset)
		return -EFAULT;
	base = page_address(page);
	if (!base)
		return -EFAULT;
	/* K-1: the direct-map address of the checked page, not a reusable vmap VA. */
	return copy_from_kernel_nofault(dst, (unsigned char *)base + offset, len) ? -EFAULT : 0;
}

static int kin_ram(void *ctx, __u64 addr, __u32 len)
{
	const struct nvf_ram_ops ops = { .translate = kram_translate, .ram_page = kram_page };
	return nvf_ram_range(&ops, addr, len, PAGE_SIZE);
}

static int kread_ram(void *ctx, __u64 addr, void *dst, __u32 len)
{
	const struct nvf_ram_ops ops = {
		.translate = kram_translate, .ram_page = kram_page, .copy_page = kcopy_page,
	};
	return nvf_ram_read(&ops, addr, dst, len, PAGE_SIZE);
}
#endif
