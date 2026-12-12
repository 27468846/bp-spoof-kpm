// stealth_ext.c —— 按《王者荣耀安全机制分析》《完整审计报告》《坐标读取架构分析》里
// 列出的暴露面补的内核侧隐藏层。
//
// 覆盖项与文档依据：
//   1) maps / smaps 里的注入库路径 —— 3.7.5「注入层是唯一必须依赖藏的环节」
//      ACE 侧证据：ms_scan_start / module_size_in_range / wild scan（§33、§39）
//   2) 工具文件与目录（kpatch、kpm、ko、tramp_ctl）—— 3.7.5「KernelPatch 宿主痕迹」
//   3) inotify 自监视 —— §33「inotify_init / inotify_add_watch」
//
// 全部走 syscall 层，不碰内核 text、不改目标进程内存，卸载即恢复。

#include "bp_spoof.h"
#include <hook.h>
#include <syscall.h>
#include <log.h>
#include <linux/string.h>
#include <linux/kernel.h>
#include <uapi/asm-generic/unistd.h>

#ifndef __NR_newfstatat
#define __NR_newfstatat 79
#endif
#ifndef __NR_faccessat2
#define __NR_faccessat2 439
#endif

#define SE_BUF      96
#define SE_FD_MAX   1024

/* 定长二维字符数组：不产生 .rodata 重定位，KPM 加载器只认这种布局 */
#define SE_PAT_W 24

static const char se_lib_pat[][SE_PAT_W] = {
    "gadget", "zygisk", "riru", "lspd", "xposed", "kpatch", "tramp", "kpm",
};
#define SE_LIB_N ((int)(sizeof(se_lib_pat) / SE_PAT_W))

static const char se_file_pat[][SE_PAT_W] = {
    "/data/adb/kpatch", ".kpm", "tramp_ctl", "/data/local/tmp/pp",
};
#define SE_FILE_N ((int)(sizeof(se_file_pat) / SE_PAT_W))

static const char se_maps_pat[][SE_PAT_W] = { "/maps", "/smaps" };
#define SE_MAPS_N 2

static int g_se_level;   /* 0 关 / 1 基础 */
static int g_maps_hooked;
static u8 g_maps_fd[SE_FD_MAX];

static int se_slen(const char *s)
{
    int n = 0;

    while (s[n]) n++;
    return n;
}

static int se_find(const char *p, int len, const char pat[][SE_PAT_W], int np)
{
    int i, k, pl;

    for (i = 0; i < np; i++) {
        pl = se_slen(pat[i]);
        if (!pl || pl > len) continue;
        for (k = 0; k + pl <= len; k++) {
            if (p[k] != pat[i][0]) continue;
            if (memcmp(p + k, pat[i], (unsigned long)pl) == 0) return k;
        }
    }
    return -1;
}

static int se_scan(const char *p, int len, const char pat[][SE_PAT_W], int np)
{
    return se_find(p, len, pat, np) >= 0;
}

/* ---------------- maps 行内路径抹白 ---------------- */

static void se_blank_buf(char __user *ubuf, long n)
{
    char tmp[512];
    char out[512];
    long off = 0;
    int i, j, hit, changed, pos;

    if (n <= 0) return;
    while (off < n) {
        long chunk = n - off;

        if (chunk > (long)sizeof(tmp)) chunk = (long)sizeof(tmp);
        if (g_bp_ops.copy_from_user(tmp, ubuf + off, (unsigned long)chunk)) return;

        for (i = 0; i < chunk; i++) out[i] = tmp[i];
        changed = 0;
        pos = 0;
        while (pos < chunk) {
            hit = se_find(tmp + pos, (int)(chunk - pos), se_lib_pat, SE_LIB_N);
            if (hit < 0) break;
            hit += pos;
            /* 退到本行路径字段起点：inode 之后、空格之后 */
            j = hit;
            while (j > 0 && tmp[j - 1] != '\n' && tmp[j - 1] != ' ') j--;
            /* 抹到行尾 */
            for (i = j; i < chunk && tmp[i] != '\n'; i++) {
                out[i] = ' ';
                changed = 1;
            }
            pos = i;
        }
        if (changed && g_bp_ops.copy_to_user(ubuf + off, out, (unsigned long)chunk)) return;
        off += chunk;
    }
}

/* ---------------- openat：隐藏工具文件 + 标记 maps fd ---------------- */

static void se_open_before(hook_fargs4_t *args, void *udata)
{
    const char __user *up;
    char kbuf[SE_BUF];
    long n;

    (void)udata;
    args->local.data0 = 0;
    if (!g_se_level) return;

    up = (const char __user *)syscall_argn(args, 1);
    if (!up) return;
    /* 先取 1 字节判首字符，省掉绝大多数相对路径的整串拷贝 */
    if (g_bp_ops.copy_from_user(kbuf, up, 1) || kbuf[0] != '/') return;
    n = (long)g_bp_ops.copy_from_user(kbuf, up, sizeof(kbuf) - 1);
    if (n <= 0) return;
    kbuf[n] = 0;

    if (!bp_caller_allowed() && se_scan(kbuf, (int)n, se_file_pat, SE_FILE_N)) {
        args->skip_origin = 1;
        args->ret = (u64)-2; /* -ENOENT */
        return;
    }

    if (g_maps_hooked && !memcmp(kbuf, "/proc/", 6) &&
        se_scan(kbuf, (int)n, se_maps_pat, SE_MAPS_N))
        args->local.data0 = 1;
}

static void se_open_after(hook_fargs4_t *args, void *udata)
{
    long fd = (long)args->ret;

    (void)udata;
    if (fd < 0 || fd >= SE_FD_MAX) return;
    g_maps_fd[fd] = (u8)(args->local.data0 ? 1 : 0);
}

/* ---------------- close / read / pread64 ---------------- */

static void se_noop(hook_fargs4_t *args, void *udata)
{
    (void)args;
    (void)udata;
}

static void se_close_before(hook_fargs4_t *args, void *udata)
{
    long fd = (long)syscall_argn(args, 0);

    (void)udata;
    if (fd >= 0 && fd < SE_FD_MAX) g_maps_fd[fd] = 0;
}

static void se_read_after(hook_fargs4_t *args, void *udata)
{
    long fd, n;
    char __user *buf;

    (void)udata;
    if (!g_maps_hooked) return;
    fd = (long)syscall_argn(args, 0);
    if (fd < 0 || fd >= SE_FD_MAX || !g_maps_fd[fd]) return;
    n = (long)args->ret;
    if (n <= 0) return;
    buf = (char __user *)syscall_argn(args, 1);
    if (!buf) return;
    se_blank_buf(buf, n);
}

/* ---------------- 路径类 syscall：命中返 ENOENT ---------------- */

static void se_path_before(hook_fargs4_t *args, void *udata)
{
    const char __user *up;
    char kbuf[SE_BUF];
    long n;

    (void)udata;
    if (!g_se_level || bp_caller_allowed()) return;

    up = (const char __user *)syscall_argn(args, 1);
    if (!up) return;
    if (g_bp_ops.copy_from_user(kbuf, up, 1) || kbuf[0] != '/') return;
    n = (long)g_bp_ops.copy_from_user(kbuf, up, sizeof(kbuf) - 1);
    if (n <= 0) return;
    kbuf[n] = 0;

    if (se_scan(kbuf, (int)n, se_file_pat, SE_FILE_N)) {
        args->skip_origin = 1;
        args->ret = (u64)-2;
    }
}

/* ---------------- inotify_add_watch：不注册、不报错 ---------------- */

static int g_fake_wd = 0x4000;

static void se_inotify_before(hook_fargs4_t *args, void *udata)
{
    const char __user *up;
    char kbuf[SE_BUF];
    long n;

    (void)udata;
    if (!g_se_level) return;

    up = (const char __user *)syscall_argn(args, 1);
    if (!up) return;
    if (g_bp_ops.copy_from_user(kbuf, up, 1) || kbuf[0] != '/') return;
    n = (long)g_bp_ops.copy_from_user(kbuf, up, sizeof(kbuf) - 1);
    if (n <= 0) return;
    kbuf[n] = 0;

    if (se_scan(kbuf, (int)n, se_file_pat, SE_FILE_N) || se_scan(kbuf, (int)n, se_lib_pat, SE_LIB_N)) {
        g_fake_wd++;
        if (g_fake_wd < 0x4000) g_fake_wd = 0x4000;
        args->skip_origin = 1;
        args->ret = (u64)g_fake_wd;
    }
}

/* ---------------- 安装 ---------------- */

static void se_install_base(void)
{
    hook_syscalln(__NR_openat, 4, (void *)se_open_before, (void *)se_open_after, 0);

    hook_syscalln(__NR_faccessat, 3, (void *)se_path_before, 0, 0);
    hook_syscalln(__NR_faccessat2, 4, (void *)se_path_before, 0, 0);
    hook_syscalln(__NR_newfstatat, 4, (void *)se_path_before, 0, 0);
    hook_syscalln(__NR_statx, 5, (void *)se_path_before, 0, 0);
    hook_syscalln(__NR_readlinkat, 4, (void *)se_path_before, 0, 0);

    hook_syscalln(__NR_inotify_add_watch, 3, (void *)se_inotify_before, 0, 0);
}

static void se_uninstall_base(void)
{
    unhook_syscalln(__NR_openat, (void *)se_open_before, (void *)se_open_after);

    unhook_syscalln(__NR_faccessat, (void *)se_path_before, 0);
    unhook_syscalln(__NR_faccessat2, (void *)se_path_before, 0);
    unhook_syscalln(__NR_newfstatat, (void *)se_path_before, 0);
    unhook_syscalln(__NR_statx, (void *)se_path_before, 0);
    unhook_syscalln(__NR_readlinkat, (void *)se_path_before, 0);

    unhook_syscalln(__NR_inotify_add_watch, (void *)se_inotify_before, 0);
}

/* close / read / pread64 是全局热路径，只在 level 2（maps 抹白）时挂 */
static void se_install_maps(void)
{
    int i;

    if (g_maps_hooked) return;
    for (i = 0; i < SE_FD_MAX; i++) g_maps_fd[i] = 0;

    hook_syscalln(__NR_close, 3, (void *)se_close_before, 0, 0);
    hook_syscalln(__NR_read, 3, (void *)se_noop, (void *)se_read_after, 0);
    hook_syscalln(__NR_pread64, 4, (void *)se_noop, (void *)se_read_after, 0);
    g_maps_hooked = 1;
}

static void se_uninstall_maps(void)
{
    int i;

    if (!g_maps_hooked) return;
    unhook_syscalln(__NR_close, (void *)se_close_before, 0);
    unhook_syscalln(__NR_read, (void *)se_noop, (void *)se_read_after);
    unhook_syscalln(__NR_pread64, (void *)se_noop, (void *)se_read_after);
    for (i = 0; i < SE_FD_MAX; i++) g_maps_fd[i] = 0;
    g_maps_hooked = 0;
}

int stealth_ext_install(void)
{
    se_install_base();
    g_se_level = 1;
    logki("bp-spoof: stealth_ext base installed (level 1)\n");
    return 0;
}

void stealth_ext_uninstall(void)
{
    g_se_level = 0;
    se_uninstall_maps();
    se_uninstall_base();
}

void stealth_ext_set(int on)
{
    on = on ? 1 : 0;

    if (on && g_se_level == 0) {
        se_install_base();
    } else if (!on && g_se_level) {
        se_uninstall_maps();
        se_uninstall_base();
    }
    g_se_level = on;
}

void stealth_ext_set_maps(int on)
{
    if (on) {
        if (g_se_level) se_install_maps();
    } else {
        se_uninstall_maps();
    }
}

int stealth_ext_maps_state(void)
{
    return g_maps_hooked;
}

int stealth_ext_state(void)
{
    return g_se_level;
}
