// tracerpid_hide.c
#include "bp_spoof.h"
#include <hook.h>
#include <kallsyms.h>
#include <log.h>
#include <linux/string.h>

/* leading fields of struct seq_file, identical across 4.14 .. 6.x */
struct seq_file_head {
    char *buf;
    size_t size;
    size_t from;
    size_t count;
};

static void *g_proc_status;
static int g_tracer_on;

static void tracer_before(hook_fargs4_t *args, void *udata)
{
    struct seq_file_head *m = (struct seq_file_head *)args->arg0;
    struct task_struct *task = (struct task_struct *)args->arg3;
    int tgid;

    (void)udata;

    args->local.data1 = 1;              /* 1 = nothing to do in after() */
    if (!m || !m->buf) return;

    tgid = task ? bp_tgid_of_task(task) : 0;
    if (!bp_pid_in_scope(tgid)) return;

    args->local.data0 = (u64)m->count;  /* region start */
    args->local.data2 = (u64)m->buf;
    args->local.data3 = (u64)m->size;
    args->local.data1 = 0;
}

static void tracer_after(hook_fargs4_t *args, void *udata)
{
    struct seq_file_head *m = (struct seq_file_head *)args->arg0;
    const char *key = "TracerPid:\t";
    char *p, *e;
    u64 start = args->local.data0;
    u64 size = args->local.data3;
    u64 end;

    (void)udata;

    if (!m || args->local.data1 || !args->local.data2) return;

    end = (u64)m->count;
    if (end <= start || end > size) return;

    p = (char *)args->local.data2 + start;
    e = (char *)args->local.data2 + end;
    if (e - p > (long)size) return;

    while (p + 11 <= e) {
        if (!memcmp(p, key, 11)) {
            char *q = p + 11;
            while (q < e && *q >= '0' && *q <= '9') { *q = '0'; q++; }
            return;
        }
        p++;
    }
}

void tracer_hide_install(void)
{
    if (!g_tracer_on) return;

    g_proc_status = (void *)kallsyms_lookup_name("proc_pid_status");
    if (!g_proc_status) {
        logke("bp-spoof: proc_pid_status not found, TracerPid stays visible\n");
        return;
    }

    {
        hook_err_t err = hook_wrap4(g_proc_status, tracer_before, tracer_after, 0);
        if (err) logke("bp-spoof: hook proc_pid_status failed: %d\n", err);
        else logki("bp-spoof: TracerPid hidden\n");
    }
}

void tracer_hide_uninstall(void)
{
    if (g_proc_status) unhook(g_proc_status);
}

void tracer_hide_set(int on)
{
    g_tracer_on = on ? 1 : 0;
}
