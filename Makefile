# bp-spoof-kpm/Makefile
ifndef TARGET_COMPILE
$(error TARGET_COMPILE not set, export TARGET_COMPILE=aarch64-linux-gnu-)
endif
ifndef KP_DIR
KP_DIR = ../KernelPatch
endif

CC := $(TARGET_COMPILE)gcc
KROOT := $(KP_DIR)/kernel

MODULE_NAME := bp-spoof

INCLUDE_DIRS := . include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach d,$(INCLUDE_DIRS),-I$(KROOT)/$(d))

CFLAGS := -nostdinc -Wall -Wno-unused-variable -Wno-unused-function \
          -fno-stack-protector -fno-pic -fno-pie -O2 -g0 \
          -fno-asynchronous-unwind-tables -fno-unwind-tables \
          -mgeneral-regs-only -march=armv8-a \
          -fno-builtin -fno-tree-loop-distribute-patterns \
          $(INCLUDE_FLAGS)

SRCS := bp_spoof.c ptrace_spoof.c perf_spoof.c tracerpid_hide.c stealth_hook_internal.c stealth_ext.c kpm_main.c
OBJS := $(SRCS:.c=.o)

.PHONY: all clean

all: $(MODULE_NAME).kpm

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

# .kpm must stay an ELF relocatable (ET_REL); objcopy -O binary breaks the loader
# -fno-builtin / -fno-tree-loop-distribute-patterns: 阻止 GCC 把数组拷贝循环改写成
# memcpy/memset，否则会产生 R_AARCH64_CALL26 到内核符号，加载时 ±128MB 溢出 -> -ENOEXEC
$(MODULE_NAME).kpm: $(OBJS)
	$(CC) -r -o $@ $^
	@echo "==== KPM built: $(MODULE_NAME).kpm ===="
	@ls -lh $@

clean:
	rm -f *.o *.elf *.kpm
