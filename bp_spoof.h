// bp_spoof.h
#ifndef BP_SPOOF_H
#define BP_SPOOF_H

#include <ktypes.h>

struct task_struct;

#define BP_SLOT_MAX   16
#define BP_STATE_MAX  128

/* arch/arm64 gfp bits: GFP_KERNEL = RECLAIM|IO|FS */
#define BP_GFP_KERNEL 0xcc0u

#define PERF_TYPE_BREAKPOINT_V 5
#define HW_BREAKPOINT_X_V      4
#define HW_BREAKPOINT_LEN_4_V  4

#define NT_HW_BREAK_V 0x402
#define NT_HW_WATCH_V 0x403

struct bp_slot {
    u64 addr;
    u32 ctrl;
    u32 pad;
};

/* mirror of the kernel's per-thread debug.register array */
struct bp_thread_state {
    int tid;
    int tgid;
    struct bp_slot brk[BP_SLOT_MAX];
    struct bp_slot wat[BP_SLOT_MAX];
};

/* KP does not export these, resolve through kallsyms_lookup_name */
struct bp_ops {
    void *(*kmalloc)(size_t, unsigned int);
    void (*kfree)(const void *);
    unsigned long (*copy_from_user)(void *, const void __user *, unsigned long);
    unsigned long (*copy_to_user)(void __user *, const void *, unsigned long);
    struct task_struct *(*find_task_by_vpid)(int);
    int (*task_pid_nr_ns)(void *task, int type, void *ns);
    void *(*register_user_hw_breakpoint)(void *attr, void *fn, void *ctx, struct task_struct *task);
};

#define MAX_ALLOW_UID 8
extern struct bp_ops g_bp_ops;
extern int g_allow_uids[MAX_ALLOW_UID];
extern int g_allow_cnt;
extern int g_scope_pid;
extern int g_n_brps;
extern int g_n_wrps;
extern int g_dbg_ver;

int bp_spoof_init(void);
int bp_caller_allowed(void);
int bp_pid_in_scope(int tgid);
void bp_allow_uid(int uid);
void bp_set_scope(int pid);

struct bp_thread_state *bp_state_get(int tid, int create);
struct bp_thread_state *bp_state_find(int tid);
int bp_tgid_of(int tid);
int bp_tgid_of_task(void *task);

void tracer_hide_install(void);
void tracer_hide_uninstall(void);
void tracer_hide_set(int on);

void ptrace_spoof_install(void);
void ptrace_spoof_uninstall(void);
void perf_spoof_install(void);
void perf_spoof_uninstall(void);

int hwbp_install(int pid, u64 addr);

int stealth_ext_install(void);
void stealth_ext_uninstall(void);
void stealth_ext_set(int on);
int stealth_ext_state(void);
void stealth_ext_set_maps(int on);
int stealth_ext_maps_state(void);
void stealth_ext_set_drv(int on);
int stealth_ext_drv_state(void);

/* fd 视图类型（stealth_ext.c 打标，drv_hide.c 判定） */
#define SE_KIND_NONE      0
#define SE_KIND_MAPS      1
#define SE_KIND_DIR_DEV   2
#define SE_KIND_DIR_MOD   3
#define SE_KIND_DIR_MISC  4
#define SE_KIND_MODULES   5
#define SE_KIND_KALLSYMS  6
#define SE_KIND_PROC_MISC 7
#define SE_KIND_DEVICES   8
#define SE_KIND_KMSG      9

/* drv_hide.c —— 驱动暴露面判定 */
int drv_name_eq(const char *s, int len);
int drv_path_hit(const char *path, int len);
int drv_line_hit(int kind, const char *line, int len);
int drv_entry_hit(const char *name, int len);
int drv_add_name(const char *s);
int drv_name_count(void);
void drv_names_reset(void);

#endif
