// perf_spoof.c
#include "bp_spoof.h"
#include <hook.h>
#include <syscall.h>
#include <log.h>
#include <linux/string.h>
#include <uapi/asm-generic/unistd.h>
#include <asm/current.h>

/* perf_event_attr prefix, offsets are the kernel ABI:
   0 type 4 size 8 config 16 sample_period 24 sample_type
   32 read_format 40 flags 48 wakeup_events 52 bp_type 56 bp_addr 64 bp_len */
struct perf_attr_prefix {
    u32 type;
    u32 size;
    u64 config;
    u64 sample_period;
    u64 sample_type;
    u64 read_format;
    u64 flags;
    u32 wakeup_events;
    u32 bp_type;
    u64 bp_addr;
    u64 bp_len;
};

static void perf_before(hook_fargs5_t *args, void *udata)
{
    void __user *uattr = (void __user *)syscall_argn(args, 0);
    int pid = (int)syscall_argn(args, 1);
    struct perf_attr_prefix a;
    struct bp_thread_state *st;
    int tid, tgid, i, is_brk, n;

    (void)udata;

    if (!uattr) return;
    if (bp_caller_allowed()) return;
    if (g_bp_ops.copy_from_user(&a, uattr, sizeof(a))) return;
    if (a.type != PERF_TYPE_BREAKPOINT_V) return;

    /* pid == 0 means the current task, pid > 0 is the target tid */
    tid = pid;
    if (tid <= 0) {
        tid = g_bp_ops.task_pid_nr_ns ? g_bp_ops.task_pid_nr_ns(current, 0, 0) : 0;
        if (tid <= 0) return;
    }

    tgid = bp_tgid_of(tid);
    if (tgid <= 0) tgid = tid;
    if (!bp_pid_in_scope(tgid)) return;

    st = bp_state_get(tid, 1);
    if (!st) return;
    st->tgid = tgid;

    is_brk = (a.bp_type == HW_BREAKPOINT_X_V);
    n = is_brk ? g_n_brps : g_n_wrps;
    if (n > BP_SLOT_MAX) n = BP_SLOT_MAX;

    for (i = 0; i < n; i++) {
        struct bp_slot *s = is_brk ? &st->brk[i] : &st->wat[i];
        if (s->ctrl == 0 && s->addr == 0) {
            s->addr = a.bp_addr;
            s->ctrl = a.bp_len | (a.bp_type << 3);
            return;
        }
    }

    /* no free slot, the kernel would say the same */
    args->ret = (u64)-28;
    args->skip_origin = 1;
}

static void perf_after(hook_fargs5_t *args, void *udata)
{
    (void)args;
    (void)udata;
}

void perf_spoof_install(void)
{
    hook_err_t err = hook_syscalln(__NR_perf_event_open, 5, (void *)perf_before, (void *)perf_after, 0);
    if (err) logke("bp-spoof: hook perf_event_open failed: %d\n", err);
    else logki("bp-spoof: perf_event_open hook installed\n");
}

void perf_spoof_uninstall(void)
{
    unhook_syscalln(__NR_perf_event_open, (void *)perf_before, (void *)perf_after);
}
