// drv_hide.c —— 内核读写驱动（ko / KPM）暴露面隐藏
//
// 覆盖的是"驱动自己怎么被看见"，而不是驱动做了什么：
//   1) /dev/<name>            字符设备节点（含 "(deleted)" 形态）
//   2) /sys/module/<name>     模块目录及其属性文件
//   3) /sys/class/misc/<name>、/sys/devices/virtual/misc/<name>
//   4) /proc/modules          行首模块名
//   5) /proc/kallsyms         行尾 [module]
//   6) /proc/misc、/proc/devices  第二字段设备名
//   7) /dev/kmsg              "name:" 前缀的 printk 记录
//   8) getdents64             /dev、/sys/module、/sys/class/misc 的目录项
//
// 名字表可在加载时用 mods=a|b|c 覆盖；默认表覆盖 LinYu / Zero / TearGame /
// Paradise / Kairos 这几套对接包里出现的模块名与设备名。

#include "bp_spoof.h"
#include <linux/string.h>
#include <linux/kernel.h>

#define DRV_MAX 24
#define DRV_W   32

static char g_drv[DRV_MAX][DRV_W];
static int g_drv_cnt;
static int g_drv_ready;

static const char g_drv_def[][DRV_W] = {
    "linyu", "linyurw", "zerorw", "TearGame", "paradise", "Paradise",
    "kairos", "Kairos", "tear", "Tear", "QX", "twt", "TWT",
};
#define DRV_DEF_N ((int)(sizeof(g_drv_def) / DRV_W))

static int dh_slen(const char *s)
{
    int n = 0;

    while (s[n]) n++;
    return n;
}

static int dh_copy(char *dst, const char *src, int cap)
{
    int i = 0;

    while (src[i] && i < cap - 1) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = 0;
    return i;
}

static void dh_names_init(void)
{
    int i;

    if (g_drv_ready) return;
    for (i = 0; i < DRV_DEF_N && i < DRV_MAX; i++)
        dh_copy(g_drv[i], g_drv_def[i], DRV_W);
    g_drv_cnt = DRV_DEF_N < DRV_MAX ? DRV_DEF_N : DRV_MAX;
    g_drv_ready = 1;
}

int drv_name_count(void)
{
    dh_names_init();
    return g_drv_cnt;
}

/* mods=a|b|c：追加到表尾，超过上限忽略 */
int drv_add_name(const char *s)
{
    int i, n = 0;

    dh_names_init();
    if (!s || !*s) return 0;
    if (g_drv_cnt >= DRV_MAX) return g_drv_cnt;

    while (s[n] && s[n] != '|' && s[n] != ' ' && s[n] != ',' && n < DRV_W - 1) n++;
    if (!n) return g_drv_cnt;
    for (i = 0; i < g_drv_cnt; i++) {
        if (dh_slen(g_drv[i]) == n && !memcmp(g_drv[i], s, (unsigned long)n))
            return g_drv_cnt;
    }
    dh_copy(g_drv[g_drv_cnt], s, DRV_W);
    g_drv_cnt++;
    return g_drv_cnt;
}

void drv_names_reset(void)
{
    g_drv_ready = 0;
    g_drv_cnt = 0;
    dh_names_init();
}

/* 精确比较：长度相等且字节相同 */
int drv_name_eq(const char *s, int len)
{
    int i;

    dh_names_init();
    if (len <= 0) return 0;
    for (i = 0; i < g_drv_cnt; i++) {
        const char *n = g_drv[i];
        int nl = dh_slen(n);

        if (nl == len && !memcmp(n, s, (unsigned long)len)) return 1;
    }
    return 0;
}

/* 行内包含 "name:"（kmsg 用） */
static int dh_contains_colon(const char *line, int len)
{
    int i, k;

    for (i = 0; i < g_drv_cnt; i++) {
        const char *n = g_drv[i];
        int nl = dh_slen(n);

        if (!nl || nl + 1 > len) continue;
        for (k = 0; k + nl < len; k++) {
            if (line[k] != n[0]) continue;
            if (memcmp(line + k, n, (unsigned long)nl) == 0 && line[k + nl] == ':')
                return 1;
        }
    }
    return 0;
}

/* ---------------- 路径命中 ---------------- */

static const char dh_parent[][32] = {
    "/dev/", "/sys/module/", "/sys/class/misc/", "/sys/devices/virtual/misc/",
};
#define DH_PARENT_N ((int)(sizeof(dh_parent) / 32))

int drv_path_hit(const char *path, int len)
{
    int i;

    dh_names_init();
    if (len <= 0) return 0;

    for (i = 0; i < DH_PARENT_N; i++) {
        int pl = dh_slen(dh_parent[i]);
        int s, e;

        if (len <= pl) continue;
        if (memcmp(path, dh_parent[i], (unsigned long)pl)) continue;

        s = pl;
        e = s;
        while (e < len && path[e] != '/' && path[e] != ' ' && path[e] != '\n') e++;
        if (drv_name_eq(path + s, e - s)) return 1;
    }
    return 0;
}

/* ---------------- 文本行命中 ---------------- */

/* 取第 idx 个空白分隔字段 [s,e) */
static int dh_field(const char *line, int len, int idx, int *out_s, int *out_e)
{
    int i = 0, k = 0;

    while (i < len) {
        int s, e;

        while (i < len && (line[i] == ' ' || line[i] == '\t')) i++;
        if (i >= len) break;
        s = i;
        while (i < len && line[i] != ' ' && line[i] != '\t') i++;
        e = i;
        if (k == idx) {
            *out_s = s;
            *out_e = e;
            return 1;
        }
        k++;
    }
    return 0;
}

int drv_line_hit(int kind, const char *line, int len)
{
    int s, e;

    dh_names_init();
    if (len <= 0) return 0;

    switch (kind) {
    case SE_KIND_MODULES:
        /* name size refcnt deps state addr */
        if (dh_field(line, len, 0, &s, &e)) return drv_name_eq(line + s, e - s);
        return 0;

    case SE_KIND_KALLSYMS: {
        /* addr type sym [module] */
        int b = -1, i;

        for (i = len - 1; i >= 0; i--) {
            if (line[i] == ']') b = i;
            else if (line[i] == '[' && b > i) return drv_name_eq(line + i + 1, b - i - 1);
        }
        return 0;
    }

    case SE_KIND_PROC_MISC:
        /* minor name */
        if (dh_field(line, len, 1, &s, &e)) return drv_name_eq(line + s, e - s);
        return 0;

    case SE_KIND_DEVICES:
        /* 254 name / 10 misc */
        if (dh_field(line, len, 1, &s, &e)) return drv_name_eq(line + s, e - s);
        return 0;

    case SE_KIND_KMSG:
        return dh_contains_colon(line, len);

    default:
        return 0;
    }
}

/* ---------------- 目录项命中 ---------------- */

int drv_entry_hit(const char *name, int len)
{
    return drv_name_eq(name, len);
}
