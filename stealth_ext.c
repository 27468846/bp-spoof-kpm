// stealth_ext.c —— 内核侧暴露面隐藏层
//
// 两条线：
//   A. 工具链痕迹（原 1.3.x）：maps/smaps 注入库路径抹白、KernelPatch 工具路径隐藏、
//      inotify 自监视静默。
//   B. 驱动痕迹（1.4.0 新增，drv=1）：/dev、/sys/module、/sys/class/misc 下的
//      字符设备与模块目录，/proc/modules、/proc/kallsyms、/proc/misc、/proc/devices
//      的文本行，/dev/kmsg 的驱动 printk，以及上述目录的 getdents64 条目。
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
#ifndef __NR_getdents64
#define __NR_getdents64 61
#endif

#define SE_BUF      96
#define SE_FD_MAX   1024
#define SE_IO_MAX   65536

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

/* fd 类型表（宏定义在 bp_spoof.h） */

static int g_se_level;      /* A 层：路径 / inotify */
static int g_drv_level;     /* B 层：驱动痕迹 */
static int g_maps_on;       /* maps 抹白 */
static int g_path_hooked;
static int g_io_hooked;
static int g_dents_hooked;
static u8 g_fd_kind[SE_FD_MAX];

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

static int se_is(const char *p, int len, const char *lit)
{
    int i = 0;

    while (lit[i]) i++;
    return len == i && !memcmp(p, lit, (unsigned long)i);
}

/* 去掉尾部的 '/'，便于比较目录名 */
static int se_trim(const char *p, int len)
{
    while (len > 1 && p[len - 1] == '/') len--;
    return len;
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

/* ---------------- 文本行过滤（modules / kallsyms / misc / devices / kmsg） ---------------- */

/* 原地压掉命中行，返回新长度；失败返回原长度 */
static long se_text_filter(char __user *ubuf, long n, int kind)
{
    char *buf;
    long src = 0, dst = 0;

    if (n <= 0 || n > SE_IO_MAX) return n;
    buf = (char *)g_bp_ops.kmalloc((size_t)n + 1, BP_GFP_KERNEL);
    if (!buf) return n;
    if (g_bp_ops.copy_from_user(buf, ubuf, (unsigned long)n)) {
        g_bp_ops.kfree(buf);
        return n;
    }

    while (src < n) {
        long e = src;

        while (e < n && buf[e] != '\n') e++;

        if (!drv_line_hit(kind, buf + src, (int)(e - src))) {
            long len = e - src;

            if (dst != src) memmove(buf + dst, buf + src, (unsigned long)len);
            dst += len;
            if (e < n) buf[dst++] = '\n';
        }
        src = e < n ? e + 1 : e;
    }

    if (dst != n && dst > 0)
        g_bp_ops.copy_to_user(ubuf, buf, (unsigned long)dst);
    g_bp_ops.kfree(buf);
    return dst;
}

/* ---------------- getdents64 目录项过滤 ---------------- */

struct se_dirent64 {
    u64 ino;
    s64 off;
    u16 reclen;
    u8  type;
    char name[];
} __attribute__((packed));

static long se_dents_filter(char __user *ubuf, long n)
{
    struct se_dirent64 *d;
    char *buf;
    long src = 0, dst = 0;

    if (n <= 0 || n > SE_IO_MAX) return n;
    buf = (char *)g_bp_ops.kmalloc((size_t)n + 1, BP_GFP_KERNEL);
    if (!buf) return n;
    if (g_bp_ops.copy_from_user(buf, ubuf, (unsigned long)n)) {
        g_bp_ops.kfree(buf);
        return n;
    }

    while (src + (long)sizeof(struct se_dirent64) <= n) {
        int nl;
        int drop = 0;

        d = (struct se_dirent64 *)(buf + src);
        if (d->reclen < sizeof(struct se_dirent64) || src + d->reclen > n) break;

        nl = d->reclen - (int)sizeof(struct se_dirent64);
        if (nl > 0 && d->name[0]) {
            int i;

            for (i = 0; i < nl && d->name[i]; i++) ;
            drop = drv_entry_hit(d->name, i);
        }

        if (!drop) {
            if (dst != src) memmove(buf + dst, buf + src, (unsigned long)d->reclen);
            dst += d->reclen;
        }
        src += d->reclen;
    }

    if (dst != n && dst > 0)
        g_bp_ops.copy_to_user(ubuf, buf, (unsigned long)dst);
    g_bp_ops.kfree(buf);
    return dst;
}

/* ---------------- openat：隐藏路径 + 标记 fd 类型 ---------------- */

static int se_path_kind(const char *p, int len)
{
    len = se_trim(p, len);
    if (se_is(p, len, "/dev")) return SE_KIND_DIR_DEV;
    if (se_is(p, len, "/sys/module")) return SE_KIND_DIR_MOD;
    if (se_is(p, len, "/sys/class/misc")) return SE_KIND_DIR_MISC;
    if (se_is(p, len, "/proc/modules")) return SE_KIND_MODULES;
    if (se_is(p, len, "/proc/kallsyms")) return SE_KIND_KALLSYMS;
    if (se_is(p, len, "/proc/misc")) return SE_KIND_PROC_MISC;
    if (se_is(p, len, "/proc/devices")) return SE_KIND_DEVICES;
    if (se_is(p, len, "/dev/kmsg")) return SE_KIND_KMSG;
    if (g_maps_on && len > 6 && !memcmp(p, "/proc/", 6) &&
        se_scan(p, len, se_maps_pat, SE_MAPS_N))
        return SE_KIND_MAPS;
    return SE_KIND_NONE;
}

static void se_open_before(hook_fargs4_t *args, void *udata)
{
    const char __user *up;
    char kbuf[SE_BUF];
    long n;
    int kind;

    (void)udata;
    args->local.data0 = 0;
    if (!g_se_level && !g_drv_level) return;

    up = (const char __user *)syscall_argn(args, 1);
    if (!up) return;
    /* 先取 1 字节判首字符，省掉绝大多数相对路径的整串拷贝 */
    if (g_bp_ops.copy_from_user(kbuf, up, 1) || kbuf[0] != '/') return;
    n = (long)g_bp_ops.copy_from_user(kbuf, up, sizeof(kbuf) - 1);
    if (n <= 0) return;
    kbuf[n] = 0;

    if (g_se_level && !bp_caller_allowed() &&
        se_scan(kbuf, (int)n, se_file_pat, SE_FILE_N)) {
        args->skip_origin = 1;
        args->ret = (u64)-2; /* -ENOENT */
        return;
    }

    if (g_drv_level && !bp_caller_allowed() && drv_path_hit(kbuf, (int)n)) {
        args->skip_origin = 1;
        args->ret = (u64)-2;
        return;
    }

    kind = se_path_kind(kbuf, (int)n);
    if (kind == SE_KIND_MAPS && !g_maps_on) kind = SE_KIND_NONE;
    if (kind >= SE_KIND_MODULES && kind != SE_KIND_MAPS && !g_drv_level) kind = SE_KIND_NONE;
    if (kind == SE_KIND_DIR_DEV || kind == SE_KIND_DIR_MOD || kind == SE_KIND_DIR_MISC) {
        if (!g_drv_level) kind = SE_KIND_NONE;
    }
    args->local.data0 = (u64)kind;
}

static void se_open_after(hook_fargs4_t *args, void *udata)
{
    long fd = (long)args->ret;

    (void)udata;
    if (fd < 0 || fd >= SE_FD_MAX) return;
    g_fd_kind[fd] = (u8)args->local.data0;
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
    if (fd >= 0 && fd < SE_FD_MAX) g_fd_kind[fd] = 0;
}

static void se_read_after(hook_fargs4_t *args, void *udata)
{
    long fd, n;
    char __user *buf;
    int kind;

    (void)udata;
    fd = (long)syscall_argn(args, 0);
    if (fd < 0 || fd >= SE_FD_MAX) return;
    kind = g_fd_kind[fd];
    if (!kind) return;

    n = (long)args->ret;
    if (n <= 0) return;
    buf = (char __user *)syscall_argn(args, 1);
    if (!buf) return;

    if (kind == SE_KIND_MAPS) se_blank_buf(buf, n);
    else args->ret = (u64)se_text_filter(buf, n, kind);
}

/* ---------------- getdents64 ---------------- */

static void se_dents_before(hook_fargs4_t *args, void *udata)
{
    (void)args;
    (void)udata;
}

static void se_dents_after(hook_fargs4_t *args, void *udata)
{
    long fd, n;
    char __user *buf;
    int kind;

    (void)udata;
    if (!g_drv_level) return;
    fd = (long)syscall_argn(args, 0);
    if (fd < 0 || fd >= SE_FD_MAX) return;
    kind = g_fd_kind[fd];
    if (kind != SE_KIND_DIR_DEV && kind != SE_KIND_DIR_MOD && kind != SE_KIND_DIR_MISC)
        return;

    n = (long)args->ret;
    if (n <= 0) return;
    buf = (char __user *)syscall_argn(args, 1);
    if (!buf) return;
    args->ret = (u64)se_dents_filter(buf, n);
}

/* ---------------- 路径类 syscall：命中返 ENOENT ---------------- */

static void se_path_before(hook_fargs4_t *args, void *udata)
{
    const char __user *up;
    char kbuf[SE_BUF];
    long n;

    (void)udata;
    if (!g_se_level && !g_drv_level) return;
    if (bp_caller_allowed()) return;

    up = (const char __user *)syscall_argn(args, 1);
    if (!up) return;
    if (g_bp_ops.copy_from_user(kbuf, up, 1) || kbuf[0] != '/') return;
    n = (long)g_bp_ops.copy_from_user(kbuf, up, sizeof(kbuf) - 1);
    if (n <= 0) return;
    kbuf[n] = 0;

    if (g_se_level && se_scan(kbuf, (int)n, se_file_pat, SE_FILE_N)) {
        args->skip_origin = 1;
        args->ret = (u64)-2;
        return;
    }
    if (g_drv_level && drv_path_hit(kbuf, (int)n)) {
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
    if (!g_se_level && !g_drv_level) return;

    up = (const char __user *)syscall_argn(args, 1);
    if (!up) return;
    if (g_bp_ops.copy_from_user(kbuf, up, 1) || kbuf[0] != '/') return;
    n = (long)g_bp_ops.copy_from_user(kbuf, up, sizeof(kbuf) - 1);
    if (n <= 0) return;
    kbuf[n] = 0;

    if (se_scan(kbuf, (int)n, se_file_pat, SE_FILE_N) ||
        se_scan(kbuf, (int)n, se_lib_pat, SE_LIB_N) ||
        (g_drv_level && drv_path_hit(kbuf, (int)n))) {
        g_fake_wd++;
        if (g_fake_wd < 0x4000) g_fake_wd = 0x4000;
        args->skip_origin = 1;
        args->ret = (u64)g_fake_wd;
    }
}

/* ---------------- 安装 ---------------- */

static void se_install_path(void)
{
    if (g_path_hooked) return;

    hook_syscalln(__NR_openat, 4, (void *)se_open_before, (void *)se_open_after, 0);

    hook_syscalln(__NR_faccessat, 3, (void *)se_path_before, 0, 0);
    hook_syscalln(__NR_faccessat2, 4, (void *)se_path_before, 0, 0);
    hook_syscalln(__NR_newfstatat, 4, (void *)se_path_before, 0, 0);
    hook_syscalln(__NR_statx, 5, (void *)se_path_before, 0, 0);
    hook_syscalln(__NR_readlinkat, 4, (void *)se_path_before, 0, 0);

    hook_syscalln(__NR_inotify_add_watch, 3, (void *)se_inotify_before, 0, 0);
    g_path_hooked = 1;
}

static void se_uninstall_path(void)
{
    if (!g_path_hooked) return;

    unhook_syscalln(__NR_openat, (void *)se_open_before, (void *)se_open_after);

    unhook_syscalln(__NR_faccessat, (void *)se_path_before, 0);
    unhook_syscalln(__NR_faccessat2, (void *)se_path_before, 0);
    unhook_syscalln(__NR_newfstatat, (void *)se_path_before, 0);
    unhook_syscalln(__NR_statx, (void *)se_path_before, 0);
    unhook_syscalln(__NR_readlinkat, (void *)se_path_before, 0);

    unhook_syscalln(__NR_inotify_add_watch, (void *)se_inotify_before, 0);
    g_path_hooked = 0;
}

/* close / read / pread64 是全局热路径，maps 抹白或驱动隐藏任一开启时挂 */
static void se_install_io(void)
{
    int i;

    if (g_io_hooked) return;
    for (i = 0; i < SE_FD_MAX; i++) g_fd_kind[i] = 0;

    hook_syscalln(__NR_close, 3, (void *)se_close_before, 0, 0);
    hook_syscalln(__NR_read, 3, (void *)se_noop, (void *)se_read_after, 0);
    hook_syscalln(__NR_pread64, 4, (void *)se_noop, (void *)se_read_after, 0);
    g_io_hooked = 1;
}

static void se_uninstall_io(void)
{
    int i;

    if (!g_io_hooked) return;
    unhook_syscalln(__NR_close, (void *)se_close_before, 0);
    unhook_syscalln(__NR_read, (void *)se_noop, (void *)se_read_after);
    unhook_syscalln(__NR_pread64, (void *)se_noop, (void *)se_read_after);
    for (i = 0; i < SE_FD_MAX; i++) g_fd_kind[i] = 0;
    g_io_hooked = 0;
}

static void se_install_dents(void)
{
    if (g_dents_hooked) return;
    hook_syscalln(__NR_getdents64, 3, (void *)se_dents_before, (void *)se_dents_after, 0);
    g_dents_hooked = 1;
}

static void se_uninstall_dents(void)
{
    if (!g_dents_hooked) return;
    unhook_syscalln(__NR_getdents64, (void *)se_dents_before, (void *)se_dents_after);
    g_dents_hooked = 0;
}

int stealth_ext_install(void)
{
    se_install_path();
    g_se_level = 1;
    logki("bp-spoof: stealth_ext base installed (level 1)\n");
    return 0;
}

void stealth_ext_uninstall(void)
{
    g_se_level = 0;
    g_drv_level = 0;
    g_maps_on = 0;
    se_uninstall_dents();
    se_uninstall_io();
    se_uninstall_path();
}

void stealth_ext_set(int on)
{
    on = on ? 1 : 0;
    g_se_level = on;

    if (on) se_install_path();
    else if (!g_drv_level) se_uninstall_path();

    if (!on && !g_drv_level && !g_maps_on) se_uninstall_io();
}

void stealth_ext_set_maps(int on)
{
    g_maps_on = on ? 1 : 0;

    if (g_maps_on) {
        if (!g_se_level && !g_drv_level) se_install_path();
        se_install_io();
    } else if (!g_se_level && !g_drv_level) {
        se_uninstall_io();
    }
}

/* 驱动隐藏层：drv=1 */
void stealth_ext_set_drv(int on)
{
    on = on ? 1 : 0;
    if (on == g_drv_level) return;
    g_drv_level = on;

    if (on) {
        se_install_path();
        se_install_io();
        se_install_dents();
        logki("bp-spoof: drv hide installed (mods=%d)\n", drv_name_count());
    } else {
        se_uninstall_dents();
        if (!g_se_level && !g_maps_on) se_uninstall_io();
        if (!g_se_level) se_uninstall_path();
    }
}

int stealth_ext_maps_state(void)
{
    return g_maps_on;
}

int stealth_ext_state(void)
{
    return g_se_level;
}

int stealth_ext_drv_state(void)
{
    return g_drv_level;
}
