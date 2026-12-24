/* SPDX-License-Identifier: GPL-2.0 */
/* PCI selection from CARD_INFO. No CUDA ordinal, array position or device minor
 * is assumed to be an RM device instance. Included after the driver's nv-ioctl.h. */
#ifndef NVF_RMREAD_GPU_H
#define NVF_RMREAD_GPU_H
#include <ctype.h>
#include <stdio.h>
#include <string.h>

struct nvf_pci { unsigned domain, bus, slot, function; };

static int nvf_pci_parse(const char *text, struct nvf_pci *p)
{
	size_t n = strlen(text), d, i;
	int end = 0;

	if (n != 12 && n != 16)
		return -1;
	d = n - 8;
	for (i = 0; i < n; i++) {
		if (i == d || i == d + 3) {
			if (text[i] != ':') return -1;
		} else if (i == d + 6) {
			if (text[i] != '.') return -1;
		} else if (!isxdigit((unsigned char)text[i])) return -1;
	}
	if (sscanf(text, "%8x:%2x:%2x.%1x%n", &p->domain, &p->bus, &p->slot, &p->function, &end) != 4 ||
	    end != (int)n || p->slot > 31 || p->function > 7)
		return -1;
	return 0;
}

static int nvf_select_gpu(const nv_ioctl_card_info_t *cards, unsigned count, const struct nvf_pci *wanted,
			 char *why, size_t len)
{
	unsigned i, matches = 0, valid = 0;
	int selected = -1;

	for (i = 0; i < count; i++) {
		if (!cards[i].valid) continue;
		valid++;
		if (wanted && (cards[i].pci_info.domain != wanted->domain || cards[i].pci_info.bus != wanted->bus ||
		    cards[i].pci_info.slot != wanted->slot || cards[i].pci_info.function != wanted->function)) continue;
		selected = (int)i;
		matches++;
	}
	if (matches == 1) return selected;
	if (wanted)
		snprintf(why, len, "PCI %04x:%02x:%02x.%x matches %u cards (exactly one required)",
			 wanted->domain, wanted->bus, wanted->slot, wanted->function, matches);
	else
		snprintf(why, len, "%u GPUs: select one with --gpu-pci DOMAIN:BUS:SLOT.FUNCTION", valid);
	return -1;
}
#endif
