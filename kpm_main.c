// kpm_main.c
#include <kpmodule.h>
#include <kallsyms.h>
#include <compiler.h>
#include <log.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include "bp_spoof.h"

KPM_NAME("bp-spoof");
KPM_VERSION("1.4.0");
KPM_LICENSE("GPL");
KPM_AUTHOR("xlin");
KPM_DESCRIPTION("TracerPid + HWBP spoof; drv hide on by default, ptrace/perf/hide/maps opt-in");

static int target_pid;
static u64 target_addr;
static int scope_explicit;
static int tracer_explicit = -1;
static int stealth_pending;
static int maps_pending;
static int ptrace_pending;
static int perf_pending;
static int drv_pending = 1;
static int ptrace_on;
static int perf_on;

static u64 parse_num(const char *s, int base)
{
    u64 v = 0;
    int d;

    while (*s == ' ' || *s == '\t') s++;
    if (base == 16 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;

    for (;; s++) {
        if (*s >= '0' && *s <= '9') d = *s - '0';
        else if (base == 16 && *s >= 'a' && *s <= 'f') d = *s - 'a' + 10;
        else if (base == 16 && *s >= 'A' && *s <= 'F') d = *s - 'A' + 10;
        else break;
        v = v * (u64)base + (u64)d;
    }
    return v;
}

static int token_eq(const char *p, const char *key, int *out_off)
{
    int n = 0;
    while (key[n]) {
        if (p[n] != key[n]) return 0;
        n++;
    }
    *out_off = n;
    return 1;
}

static void ptrace_switch(int on)
{
    if (on && !ptrace_on) {
        ptrace_spoof_install();
        ptrace_on = 1;
    } else if (!on && ptrace_on) {
        ptrace_spoof_uninstall();
        ptrace_on = 0;
    }
}

static void perf_switch(int on)
{
    if (on && !perf_on) {
        perf_spoof_install();
        perf_on = 1;
    } else if (!on && perf_on) {
        perf_spoof_uninstall();
        perf_on = 0;
    }
}

static void parse_args(const char *args)
{
    const char *p = args;
    int off;

    while (p && *p) {
        while (*p == ' ' || *p == ',' || *p == '\t') p++;
        if (!*p) break;

        if (token_eq(p, "pid=", &off)) {
            target_pid = (int)parse_num(p + off, 10);
            p += off;
        } else if (token_eq(p, "offset=", &off)) {
            target_addr = parse_num(p + off, 16);
            p += off;
        } else if (token_eq(p, "addr=", &off)) {
            target_addr = parse_num(p + off, 16);
            p += off;
        } else if (token_eq(p, "allow=", &off)) {
            bp_allow_uid((int)parse_num(p + off, 10));
            p += off;
        } else if (token_eq(p, "scope=", &off)) {
            bp_set_scope((int)parse_num(p + off, 10));
            scope_explicit = 1;
            p += off;
        } else if (token_eq(p, "maps=", &off)) {
            maps_pending = (int)parse_num(p + off, 10);
            p += off;
        } else if (token_eq(p, "hide=", &off)) {
            stealth_pending = (int)parse_num(p + off, 10);
            p += off;
        } else if (token_eq(p, "ptrace=", &off)) {
            ptrace_pending = (int)parse_num(p + off, 10);
            p += off;
        } else if (token_eq(p, "perf=", &off)) {
            perf_pending = (int)parse_num(p + off, 10);
            p += off;
        } else if (token_eq(p, "tracer=", &off)) {
            tracer_explicit = (int)parse_num(p + off, 10);
            p += off;
        } else if (token_eq(p, "drv=", &off)) {
            drv_pending = (int)parse_num(p + off, 10);
            p += off;
        } else if (token_eq(p, "mods=", &off)) {
            const char *q = p + off;

            while (*q && *q != ' ' && *q != ',') {
                drv_add_name(q);
                while (*q && *q != '|' && *q != ' ' && *q != ',') q++;
                if (*q == '|') q++;
            }
            p = q;
        } else {
            while (*p && *p != ' ' && *p != ',') p++;
        }
    }
}

static long bp_spoof_module_init(const char *args, const char *event, void *__user reserved)
{
    int rc;

    logki("bp-spoof: init, event=%s args=%s\n", event ? event : "null", args ? args : "null");

    rc = bp_spoof_init();
    if (rc) return rc;

    parse_args(args);
    if (target_pid) logki("bp-spoof: target pid=%d addr=%llx\n", target_pid, target_addr);

    if (!scope_explicit && target_pid) bp_set_scope(target_pid);
    tracer_hide_set(tracer_explicit >= 0 ? tracer_explicit : (g_scope_pid ? 1 : 0));

    ptrace_switch(ptrace_pending);
    perf_switch(perf_pending);
    if (stealth_pending) stealth_ext_set(1);
    if (maps_pending) stealth_ext_set_maps(1);
    if (drv_pending) stealth_ext_set_drv(1);
    tracer_hide_install();

    logki("bp-spoof: scope=%d allow_cnt=%d tracer=%d ptrace=%d perf=%d hide=%d maps=%d drv=%d mods=%d\n",
          g_scope_pid, g_allow_cnt, tracer_explicit, ptrace_on, perf_on,
          stealth_ext_state(), stealth_ext_maps_state(),
          stealth_ext_drv_state(), drv_name_count());

    if (target_pid && target_addr) {
        rc = hwbp_install(target_pid, target_addr);
        if (rc) logke("bp-spoof: hwbp install failed: %d\n", rc);
    }

    return 0;
}

static int ctl_kv(const char *p, const char *key, int *out)
{
    int i = 0;
    while (key[i]) {
        if (p[i] != key[i]) return 0;
        i++;
    }
    *out = (int)parse_num(p + i, 10);
    return 1;
}

static long bp_spoof_ctl0(const char *ctl_args, char *__user out_msg, int outlen)
{
    char buf[160];
    const char *p = ctl_args;
    int v;
    int n;

    while (p && *p) {
        while (*p == ' ' || *p == ',' || *p == '\t') p++;
        if (!*p) break;

        if (ctl_kv(p, "hide=", &v)) stealth_ext_set(v);
        else if (ctl_kv(p, "maps=", &v)) stealth_ext_set_maps(v);
        else if (ctl_kv(p, "ptrace=", &v)) ptrace_switch(v);
        else if (ctl_kv(p, "perf=", &v)) perf_switch(v);
        else if (ctl_kv(p, "tracer=", &v)) tracer_hide_set(v);
        else if (ctl_kv(p, "allow=", &v)) bp_allow_uid(v);
        else if (ctl_kv(p, "scope=", &v)) bp_set_scope(v);
        else if (ctl_kv(p, "drv=", &v)) stealth_ext_set_drv(v);

        while (*p && *p != ' ' && *p != ',') p++;
    }

    n = snprintf(buf, sizeof(buf),
                 "brps=%d wrps=%d dbgver=%d scope=%d allow=%d tracer=%d ptrace=%d perf=%d hide=%d maps=%d drv=%d mods=%d",
                 g_n_brps, g_n_wrps, g_dbg_ver, g_scope_pid, g_allow_cnt,
                 tracer_explicit, ptrace_on, perf_on,
                 stealth_ext_state(), stealth_ext_maps_state(),
                 stealth_ext_drv_state(), drv_name_count());

    if (n > 0) {
        logki("bp-spoof: %s\n", buf);
        if (g_bp_ops.copy_to_user && outlen > 0) {
            int len = n < outlen ? n : outlen;
            g_bp_ops.copy_to_user(out_msg, buf, len);
        }
    }
    return 0;
}

static long bp_spoof_exit(void *__user reserved)
{
    (void)reserved;
    stealth_ext_uninstall();
    tracer_hide_uninstall();
    ptrace_spoof_uninstall();
    perf_spoof_uninstall();
    logki("bp-spoof: exit\n");
    return 0;
}

KPM_INIT(bp_spoof_module_init);
KPM_CTL0(bp_spoof_ctl0);
KPM_EXIT(bp_spoof_exit);
