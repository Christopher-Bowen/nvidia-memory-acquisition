# nvf-rmread (Stage 4 PR 4-2b-2): the module against a kernel's build tree, the tool against one tag's driver source.
#
#   make module [KDIR=/lib/modules/<release>/build]     nvf_rmread.ko (Kbuild), here
#   make tool NV_SRC=<open-gpu-kernel-modules at the tag> [TOOL=<path>]   nvf-rmread with that tag's RM ABI
#   make harness [HARNESS=<path>]                         the test harness (tests/test_rmread.py builds its own)
#
# Build in a copy of this directory under the run's directory (README.md): the kernel's build writes its objects
# next to the sources.

KDIR ?= /lib/modules/$(shell uname -r)/build
TOOL ?= nvf-rmread
HARNESS ?= nvf_rmread_harness
CFLAGS_TOOL = -std=gnu11 -O2 -Wall -Wextra -Werror

.PHONY: module tool harness clean

module:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

tool: nvf-rmread.c nvf_rmread_uapi.h nvf_rmread_layoutfile.h nvf_rmread_gpu.h
	@test -n "$(NV_SRC)" || { echo "make tool needs NV_SRC=<open-gpu-kernel-modules tree at the driver's tag>"; exit 1; }
	@test -f "$(NV_SRC)/src/common/sdk/nvidia/inc/nvos.h" || { echo "$(NV_SRC) is not an open-gpu-kernel-modules tree"; exit 1; }
	$(CC) $(CFLAGS_TOOL) -DNV_LINUX -I$(NV_SRC)/src/common/sdk/nvidia/inc -I$(NV_SRC)/kernel-open/common/inc \
	    -I$(NV_SRC)/src/nvidia/arch/nvalloc/unix/include -I$(NV_SRC)/src/common/inc -o $(TOOL) nvf-rmread.c

harness: nvf_rmread_harness.c nvf_rmread_chase.h nvf_rmread_ram.h nvf_rmread_layoutfile.h nvf_rmread_uapi.h
	$(CC) $(CFLAGS_TOOL) -o $(HARNESS) nvf_rmread_harness.c

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
	rm -f nvf-rmread nvf_rmread_harness
