// bp_spoof.c
#include "bp_spoof.h"
#include <kallsyms.h>
#include <kputils.h>
#include <log.h>
#include <linux/string.h>
#include <linux/cred.h>
#include <linux/sched.h>
#include <asm/current.h>

struct bp_ops g_bp_ops;

static struct bp_thread_state g_states[BP_STATE_MAX];

int g_allow_uids[MAX_ALLOW_UID] = { 0 };
int g_allow_cnt = 1;
int g_scope_pid;

int g_n_brps = 4;
int g_n_wrps = 4;
int g_dbg_ver = 6;

#define PIDTYPE_PID_V  0
#define PIDTYPE_TGID_V 1

static unsigned long ksym(const char *name)
{
    if (!kallsyms_lookup_name) return 0;
    return kallsyms_lookup_name(name);
}

static unsigned long ksym2(const char *a, const char *b)
{
    unsigned long v = ksym(a);
    return v ? v : ksym(b);
}

/* ID_AA64DFR0_EL1: DebugVer[7:4] BRPs[15:12] WRPs[23:20], each N means N+1 slots */
static void read_debug_caps(void)
{
    u64 dfr0 = 0;
    int brps, wrps, dv;

    asm volatile("mrs %0, id_aa64dfr0_el1" : "=r"(dfr0));

    brps = (int)((dfr0 >> 12) & 0xf) + 1;
    wrps = (int)((dfr0 >> 20) & 0xf) + 1;
    dv = (int)((dfr0 >> 4) & 0xf);

    if (brps < 1 || brps > BP_SLOT_MAX) brps = 4;
    if (wrps < 1 || wrps > BP_SLOT_MAX) wrps = 4;
    if (dv < 1 || dv > 15) dv = 6;

    /* prefer the kernel's sanitised view when the symbol is reachable */
    {
        int (*slots)(int) = (void *)ksym("hw_breakpoint_slots");
        if (slots) {
            int b = slots(0);
            int w = slots(1);
            if (b >= 1 && b <= BP_SLOT_MAX) brps = b;
            if (w >= 1 && w <= BP_SLOT_MAX) wrps = w;
        }
    }

    g_n_brps = brps;
    g_n_wrps = wrps;
    g_dbg_ver = dv;
}

/* real uid from KP, effective uid computed here: su keeps ruid, flips euid */
static int current_euid(void)
{
    struct cred *cred = *(struct cred **)((uintptr_t)current + task_struct_offset.cred_offset);
    if (!cred) return -1;
    return (int)*(uid_t *)((uintptr_t)cred + cred_offset.euid_offset);
}

void bp_allow_uid(int uid)
{
    int i;
    for (i = 0; i < g_allow_cnt; i++)
        if (g_allow_uids[i] == uid) return;
    if (g_allow_cnt >= MAX_ALLOW_UID) return;
    g_allow_uids[g_allow_cnt++] = uid;
}

void bp_set_scope(int pid)
{
    g_scope_pid = pid;
}

int bp_caller_allowed(void)
{
    int ruid = (int)current_uid();
    int euid = current_euid();
    int i;

    for (i = 0; i < g_allow_cnt; i++) {
        if (g_allow_uids[i] == ruid || g_allow_uids[i] == euid) return 1;
    }
    return 0;
}

int bp_pid_in_scope(int tgid)
{
    if (!g_scope_pid) return 1;
    return tgid == g_scope_pid;
}

int bp_tgid_of(int tid)
{
    struct task_struct *task;
    int tgid;

    if (!g_bp_ops.find_task_by_vpid) return tid;
    task = g_bp_ops.find_task_by_vpid(tid);
    if (!task) return 0;
    if (!g_bp_ops.task_pid_nr_ns) return tid;

    tgid = g_bp_ops.task_pid_nr_ns(task, PIDTYPE_TGID_V, 0);
    return tgid > 0 ? tgid : tid;
}

int bp_tgid_of_task(void *task)
{
    int tgid;

    if (!task || !g_bp_ops.task_pid_nr_ns) return 0;
    tgid = g_bp_ops.task_pid_nr_ns(task, PIDTYPE_TGID_V, 0);
    return tgid > 0 ? tgid : 0;
}

struct bp_thread_state *bp_state_find(int tid)
{
    int i;
    for (i = 0; i < BP_STATE_MAX; i++)
        if (g_states[i].tid == tid && tid != 0) return &g_states[i];
    return 0;
}

struct bp_thread_state *bp_state_get(int tid, int create)
{
    struct bp_thread_state *st;
    int i;

    st = bp_state_find(tid);
    if (st || !create) return st;

    for (i = 0; i < BP_STATE_MAX; i++) {
        if (g_states[i].tid == 0) {
            memset(&g_states[i], 0, sizeof(g_states[i]));
            g_states[i].tid = tid;
            g_states[i].tgid = bp_tgid_of(tid);
            return &g_states[i];
        }
    }
    return 0;
}

int bp_spoof_init(void)
{
    memset(&g_bp_ops, 0, sizeof(g_bp_ops));

    g_bp_ops.kmalloc = (void *)ksym2("__kmalloc", "__kmalloc_noprof");
    g_bp_ops.kfree = (void *)ksym("kfree");
    g_bp_ops.copy_from_user = (void *)ksym2("_copy_from_user", "__copy_from_user");
    g_bp_ops.copy_to_user = (void *)ksym2("_copy_to_user", "__copy_to_user");
    g_bp_ops.find_task_by_vpid = (void *)ksym("find_task_by_vpid");
    g_bp_ops.task_pid_nr_ns = (void *)ksym("__task_pid_nr_ns");
    g_bp_ops.register_user_hw_breakpoint = (void *)ksym("register_user_hw_breakpoint");

    read_debug_caps();

    logki("bp-spoof: brps=%d wrps=%d dbgver=%d dbg_info=0x%x/0x%x\n",
          g_n_brps, g_n_wrps, g_dbg_ver,
          (g_dbg_ver << 8) | g_n_brps, (g_dbg_ver << 8) | g_n_wrps);
    logki("bp-spoof: copy_from=%llx copy_to=%llx find_task=%llx pid_nr_ns=%llx reg_hwbp=%llx\n",
          (u64)g_bp_ops.copy_from_user, (u64)g_bp_ops.copy_to_user,
          (u64)g_bp_ops.find_task_by_vpid, (u64)g_bp_ops.task_pid_nr_ns,
          (u64)g_bp_ops.register_user_hw_breakpoint);

    if (!g_bp_ops.copy_from_user || !g_bp_ops.copy_to_user) {
        logke("bp-spoof: user access helpers missing, abort\n");
        return -1;
    }
    return 0;
}
