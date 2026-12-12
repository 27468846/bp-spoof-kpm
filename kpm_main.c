// kpm_main.c
#include <kpmodule.h>
#include <kallsyms.h>
#include <compiler.h>
#include <log.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include "bp_spoof.h"

KPM_NAME("bp-spoof");
KPM_VERSION("1.3.0");
KPM_LICENSE("GPL");
KPM_AUTHOR("xlin");
KPM_DESCRIPTION("Debug + maps + path + inotify stealth layer against in-process ACE scans");

static int target_pid;
static u64 target_addr;
static int scope_explicit;
static int tracer_explicit = -1;
static int stealth_pending = 1;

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
        } else if (token_eq(p, "hide=", &off)) {
            stealth_pending = (int)parse_num(p + off, 10);
            p += off;
        } else if (token_eq(p, "tracer=", &off)) {
            tracer_explicit = (int)parse_num(p + off, 10);
            p += off;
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
    logki("bp-spoof: scope=%d allow_cnt=%d allow0=%d tracer=%d\n", g_scope_pid, g_allow_cnt,
          g_allow_cnt ? g_allow_uids[0] : -1, tracer_explicit);

    ptrace_spoof_install();
    perf_spoof_install();
    tracer_hide_install();
    if (stealth_pending) stealth_ext_install();

    if (target_pid && target_addr) {
        rc = hwbp_install(target_pid, target_addr);
        if (rc) logke("bp-spoof: hwbp install failed: %d\n", rc);
    }

    return 0;
}

static long bp_spoof_ctl0(const char *ctl_args, char *__user out_msg, int outlen)
{
    char buf[128];
    int n;

    if (ctl_args && ctl_args[0] == 'h' && ctl_args[5] == '=') {
        int on = ctl_args[6] == '0' ? 0 : 1;
        stealth_ext_set(on);
    }

    n = snprintf(buf, sizeof(buf),
                 "brps=%d wrps=%d dbgver=%d scope=%d allow=%d hide=%d",
                 g_n_brps, g_n_wrps, g_dbg_ver,
                 g_scope_pid, g_allow_cnt, stealth_ext_state());

    if (n > 0 && g_bp_ops.copy_to_user && outlen > 0) {
        int len = n < outlen ? n : outlen;
        g_bp_ops.copy_to_user(out_msg, buf, len);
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
