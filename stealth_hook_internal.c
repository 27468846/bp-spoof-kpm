// stealth_hook_internal.c
#include "bp_spoof.h"
#include <log.h>
#include <linux/string.h>

/* full 128-byte perf_event_attr image, only the prefix is filled in */
struct perf_attr_full {
    u32 type;
    u32 size;
    u64 config;
    u64 sample_period;
    u64 sample_type;
    u64 read_format;
    u64 flags;        /* bit0 disabled, bit4 exclude_user, bit5 exclude_kernel, bit6 exclude_hv */
    u32 wakeup_events;
    u32 bp_type;
    u64 bp_addr;
    u64 bp_len;
    u64 tail[7];
};

static u64 hwbp_hits;

static void hwbp_overflow(void *ev, void *data, void *regs)
{
    (void)ev;
    (void)data;
    (void)regs;
    hwbp_hits++;          /* no per-hit output: dmesg noise is a leak surface */
}

int hwbp_install(int pid, u64 addr)
{
    struct perf_attr_full attr;
    struct task_struct *task;
    void *ev;

    if (!g_bp_ops.register_user_hw_breakpoint) {
        logke("bp-spoof: register_user_hw_breakpoint unavailable\n");
        return -95; /* -EOPNOTSUPP */
    }
    if (!g_bp_ops.find_task_by_vpid) {
        logke("bp-spoof: find_task_by_vpid unavailable\n");
        return -95;
    }
    if (pid <= 0 || !addr) return -22; /* -EINVAL */

    task = g_bp_ops.find_task_by_vpid(pid);
    if (!task) {
        logke("bp-spoof: pid %d not found\n", pid);
        return -3; /* -ESRCH */
    }

    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_BREAKPOINT_V;
    attr.size = 128;
    attr.bp_type = HW_BREAKPOINT_X_V;
    attr.bp_addr = addr;
    attr.bp_len = HW_BREAKPOINT_LEN_4_V;
    attr.flags = (1ull << 5) | (1ull << 6); /* exclude_kernel | exclude_hv */

    ev = g_bp_ops.register_user_hw_breakpoint(&attr, (void *)hwbp_overflow, 0, task);
    if (!ev) {
        logke("bp-spoof: arm hwbp at %llx for pid %d failed\n", addr, pid);
        return -12; /* -ENOMEM, kernel returns NULL on any arm failure */
    }

    logki("bp-spoof: hwbp armed pid=%d addr=%llx\n", pid, addr);
    return 0;
}
