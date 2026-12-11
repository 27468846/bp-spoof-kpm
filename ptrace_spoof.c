// ptrace_spoof.c
#include "bp_spoof.h"
#include <hook.h>
#include <syscall.h>
#include <log.h>
#include <linux/string.h>
#include <uapi/asm-generic/unistd.h>
#include <uapi/asm/ptrace.h>
#include <uapi/linux/elf.h>

#define PTRACE_GETREGSET_V 0x4204
#define PTRACE_SETREGSET_V 0x4205

struct bp_iovec {
    void __user *base;
    u64 len;
};

_Static_assert(sizeof(struct user_hwdebug_state) == 264, "user_hwdebug_state must be 8+16*16");

static int do_get(struct bp_thread_state *st, int is_brk,
                  struct bp_iovec *iov, void __user *iov_user)
{
    struct user_hwdebug_state state;
    u32 cap, i, n;

    memset(&state, 0, sizeof(state));
    n = (u32)(is_brk ? g_n_brps : g_n_wrps);
    if (n > BP_SLOT_MAX) n = BP_SLOT_MAX;

    /* kernel: reg |= debug_monitors_arch(); reg <<= 8; reg |= num_slots */
    state.dbg_info = (u32)((g_dbg_ver << 8) | (int)n);

    for (i = 0; i < n; i++) {
        state.dbg_regs[i].addr = is_brk ? st->brk[i].addr : st->wat[i].addr;
        state.dbg_regs[i].ctrl = is_brk ? st->brk[i].ctrl : st->wat[i].ctrl;
    }

    cap = (u32)iov->len;
    if (cap > sizeof(state)) cap = (u32)sizeof(state);

    if (g_bp_ops.copy_to_user(iov->base, &state, cap)) return -14;

    iov->len = cap;
    if (g_bp_ops.copy_to_user(iov_user, iov, sizeof(*iov))) return -14;
    return 0;
}

static int do_set(struct bp_thread_state *st, int is_brk, struct bp_iovec *iov)
{
    struct user_hwdebug_state state;
    u32 cap, n, pairs, i;

    n = (u32)(is_brk ? g_n_brps : g_n_wrps);
    if (n > BP_SLOT_MAX) n = BP_SLOT_MAX;

    cap = (u32)iov->len;
    if (cap > sizeof(state)) cap = (u32)sizeof(state);

    memset(&state, 0, sizeof(state));
    if (g_bp_ops.copy_from_user(&state, iov->base, cap)) return -14;

    pairs = cap >= 8 ? (cap - 8) / 16 : 0;

    /* asking for more slots than the hardware has -> -ENOSPC, same as kernel */
    if (pairs > n) return -28;

    for (i = 0; i < pairs; i++) {
        u64 addr = state.dbg_regs[i].addr;
        u32 ctrl = state.dbg_regs[i].ctrl;

        /* bit0 = enabled; a disabled slot is accepted without validation */
        if (ctrl & 1) {
            u32 type = (ctrl >> 3) & 0x3;
            u32 len = (ctrl >> 5) & 0xff;

            if (is_brk) {
                if (type != 0) return -22;   /* BAS must be 0b00 for execute */
                if (len != 4) return -22;    /* execute bp requires len 4 */
                if (addr & 0x3) return -22;  /* word aligned */
            } else {
                if (type == 0) return -22;
                if (len != 1 && len != 2 && len != 4 && len != 8) return -22;
            }
        }

        if (is_brk) {
            st->brk[i].addr = addr;
            st->brk[i].ctrl = ctrl;
        } else {
            st->wat[i].addr = addr;
            st->wat[i].ctrl = ctrl;
        }
    }
    return 0;
}

static void ptrace_before(hook_fargs4_t *args, void *udata)
{
    long request = (long)syscall_argn(args, 0);
    int tid = (int)syscall_argn(args, 1);
    u64 note = syscall_argn(args, 2);
    void __user *data = (void __user *)syscall_argn(args, 3);
    struct bp_iovec iov;
    struct bp_thread_state *st;
    struct task_struct *task;
    int tgid, is_brk;

    (void)udata;

    if (request != PTRACE_GETREGSET_V && request != PTRACE_SETREGSET_V) return;
    if (note != NT_HW_BREAK_V && note != NT_HW_WATCH_V) return;
    if (!data) return;

    /* root callers (AGG / our own tooling) stay untouched */
    if (bp_caller_allowed()) return;

    if (!g_bp_ops.find_task_by_vpid) return;
    task = g_bp_ops.find_task_by_vpid(tid);
    if (!task) return;              /* let the kernel answer -ESRCH itself */

    tgid = g_bp_ops.task_pid_nr_ns ? g_bp_ops.task_pid_nr_ns(task, 1, 0) : tid;
    if (tgid <= 0) tgid = tid;
    if (!bp_pid_in_scope(tgid)) return;

    if (g_bp_ops.copy_from_user(&iov, data, sizeof(iov))) return;
    if (!iov.base || !iov.len) return;

    st = bp_state_get(tid, 1);
    if (!st) return;               /* table full: fall through, never fake an error */
    st->tgid = tgid;

    is_brk = (note == NT_HW_BREAK_V);
    args->skip_origin = 1;
    if (request == PTRACE_SETREGSET_V) args->ret = (u64)do_set(st, is_brk, &iov);
    else args->ret = (u64)do_get(st, is_brk, &iov, data);
}

static void ptrace_after(hook_fargs4_t *args, void *udata)
{
    (void)args;
    (void)udata;
}

void ptrace_spoof_install(void)
{
    hook_err_t err = hook_syscalln(__NR_ptrace, 4, (void *)ptrace_before, (void *)ptrace_after, 0);
    if (err) logke("bp-spoof: hook ptrace failed: %d\n", err);
    else logki("bp-spoof: ptrace hook installed\n");
}

void ptrace_spoof_uninstall(void)
{
    unhook_syscalln(__NR_ptrace, (void *)ptrace_before, (void *)ptrace_after);
}
