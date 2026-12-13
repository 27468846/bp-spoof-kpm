# bp-spoof-kpm

> ARM64 硬件断点（HWBP）伪装层 + 进程视图隐藏层 + 内核驱动痕迹隐藏层，基于 [KernelPatch](https://github.com/bmax121/KernelPatch) KPM 机制，配套 [xiaojianbang-stealth-hook](https://github.com/xiaojianbang8888/xiaojianbang-stealth-hook) 使用。

在内核态拦截 `ptrace(PTRACE_GETREGSET/SETREGSET, NT_ARM_HW_BREAK / NT_ARM_HW_WATCH)` 与 `perf_event_open` 的断点查询/注册请求，向检测方返回伪造的硬件调试寄存器视图，并隐藏目标进程的 `TracerPid`；1.3.0 起提供 maps 路径抹白、工具文件路径隐藏、inotify 自监视静默三层视图伪装；**1.4.0 起新增 `drv` 层，默认开启，专门隐藏 LinYu / Zero / TearGame / Paradise / Kairos 这类内核读写驱动的设备节点、模块目录、/proc 文本行与 dmesg 记录。**

**1.4.0 默认只开 `drv=1`**；`ptrace=` / `perf=` / `hide=` / `maps=` 仍为显式 opt-in。drv 层确实会抬高 syscall 延迟比值，不需要时用 `drv=0` 关掉。

- **模块类型**：KPM（KernelPatch Module，运行时注入内核，可动态卸载）
- **架构**：仅 ARM64（armv8-a）
- **内核要求**：3.18 – 6.6（理论范围），需开启 `CONFIG_KALLSYMS=y`、`CONFIG_KALLSYMS_ALL=y`
- **KP 版本**：≥ 0.13
- **当前版本**：1.4.0

## 版本

| 版本 | 内容 |
|---|---|
| 1.2.0 | ptrace/perf 断点视图伪造、TracerPid 隐藏、按 tid 状态表 |
| 1.3.0 | 新增 `stealth_ext`：maps/smaps 注入库路径抹白、工具文件路径隐藏、inotify 静默；`ctl0` 增 `hide=0/1` 运行时开关 |
| 1.3.1 | `hide=` 拆出 `maps=`（maps 抹白默认关，避免常驻 `read`/`close`/`pread64`）；路径拷贝前先判首字节 |
| 1.3.2 | **默认零 syscall hook**：`ptrace`/`perf`/`hide`/`maps` 全部 opt-in；修 `ctl0` 取等号下标 off-by-one；状态串同时写入 dmesg；`ctl0` 支持 `ptrace=`/`perf=`/`tracer=`/`allow=`/`scope=` 运行时切换 |
| 1.4.0 | 新增 `drv` 层并默认开启：/dev 设备节点、/sys/module 目录、/sys/class/misc、/proc/modules、/proc/kallsyms、/proc/misc、/proc/devices、/dev/kmsg、getdents64 目录项；`mods=a\|b\|c` 覆盖名字表 |

## 特性

- **GET 一律自造假表**：scope 内进程读取断点寄存器时，请求不再落到底层内核，直接返回本模块维护的假表（空表即空），避免泄露真实硬件断点快照。**需 `ptrace=1`**。
- **`dbg_info` 按真实公式伪造**：从 `ID_AA64DFR0_EL1` 读取 `DebugVer / BRPs / WRPs`，优先调用内核 `hw_breakpoint_slots()` 取 sanitised 值，按 `(DebugVer << 8) | slots` 拼装。
- **错误码对齐内核**：超出硬件槽位返回 `-ENOSPC`；槽位内已启用的控制字按执行/观察断点规则校验，非法值返回 `-EINVAL`。
- **按 tid 维护状态**：每线程一份 16 槽稠密数组，scope 判定走 tgid，主线程、子线程、`pid=0` 调用均可正确归类。
- **TracerPid 隐藏**（默认开启）：hook `proc_pid_status`，在 `/proc/<pid>/status` 输出中把 `TracerPid:` 数字位原地改写为 `0`（长度不变，不破坏 `seq_file` 布局），仅对 scope 内进程生效。
- **maps / smaps 路径抹白**（`maps=1`）：打开 `/proc/*/maps`、`/proc/*/smaps` 时在 fd 表打标记，`read`/`pread64` 返回后把含 `gadget`/`zygisk`/`riru`/`lspd`/`xposed`/`kpatch`/`tramp`/`kpm` 的行，从路径字段起整段抹成空格。
- **工具路径隐藏**（`hide=1`）：`openat`/`faccessat`/`faccessat2`/`newfstatat`/`statx`/`readlinkat` 命中 `/data/adb/kpatch`、`.kpm`、`tramp_ctl`、`/data/local/tmp/pp` 返回 `-ENOENT`，`allow=` 白名单（默认含 uid 0）放行。
- **inotify 静默**（`hide=1`）：`inotify_add_watch` 命中受保护路径或库名时，不注册也不报错，直接返回一个自增的假 wd。
- **驱动痕迹隐藏**（`drv=1`，默认开启）：按名字表隐藏 `/dev/<name>`、`/sys/module/<name>`、`/sys/class/misc/<name>`、`/sys/devices/virtual/misc/<name>`，并在 `getdents64` 层把条目从目录列举里摘掉；`/proc/modules`、`/proc/kallsyms`、`/proc/misc`、`/proc/devices`、`/dev/kmsg` 走文本行过滤。
- **静默命中**：断点命中只累加计数，不写 dmesg，避免日志成为检测痕迹。

## 1.4.0 参数一览

| 参数 | 默认 | 含义 |
|---|---|---|
| `pid=` | 无 | 十进制，目标 tgid，同时作为默认 scope |
| `addr=` / `offset=` | 无 | 十六进制，绝对用户态 VA（需配合 `pid=` 挂断点） |
| `scope=` | 0（全局） | 只对该 tgid 的 ptrace / perf / status 生效 |
| `allow=` | `0` | 可重复，白名单 uid；命中则不隐藏 |
| `tracer=` | 有 scope 即 1 | `1` 隐藏 TracerPid |
| `ptrace=` | **0** | `1` 挂 `__NR_ptrace`，启用断点寄存器伪造 |
| `perf=` | **0** | `1` 挂 `__NR_perf_event_open`，记录断点注册 |
| `hide=` | **0** | `1` 启用路径隐藏 + inotify 静默 |
| `maps=` | **0** | `1` 启用 maps 抹白 |
| `drv=` | **1** | `1` 启用驱动痕迹隐藏（`openat`/路径类/`getdents64`/`read`/`close`） |
| `mods=` | 内置名单 | `a\|b\|c`，追加设备名/模块名；内置 `linyu/linyurw/zerorw/TearGame/paradise/Paradise/kairos/Kairos/tear/Tear/QX/twt/TWT` |

`ctl0` 运行时可切换同样这批键，状态串形如：

```
brps=6 wrps=4 dbgver=6 scope=1234 allow=1 tracer=1 ptrace=0 perf=0 hide=0 maps=0 drv=1 mods=13
```

该串会同时写进内核日志，即使加载器的 `copy_to_user` 不可用，也能用 `dmesg | grep bp-spoof` 读回。

## syscall hook 数量与延迟比值

`hook_syscalln` 改写 `sys_call_table` 项 + trampoline 转发，单次调用开销稳定但可观。第三方检测工具（如 Hunter 的 `Check Root For SideChannel`）用 syscall 往返延迟的比值判定内核是否被改写，阈值约 1.2：

| 装载状态 | ratio0 / ratio1 |
|---|---|
| 全无 KPM | ≈ 1.00 |
| 6 条路径 hook（soter-hide） | 1.45 / 1.50 |
| 9 条 hook（bp-spoof 1.3.0 默认） | 1.53 ~ 1.67 / 1.60 ~ 1.72 |
| 1.3.2 默认（仅 TracerPid 函数 hook） | ≈ 1.00，无该检测项 |
| 1.4.0 默认（drv=1，10 条 hook） | 预计 1.5 上下，未单独标定 |

同一状态下重复测量有 ±0.15 抖动，单次读数不足以下结论。结论：**路径/maps/inotify 对读不到 `/data/adb` 的非 root 进程没有实际收益，却必然抬高延迟比值**；drv 层的收益取决于对方是否真去列 `/dev`、读 `/proc/modules`，不打这些检测就用 `drv=0`。

## 工作原理

```
检测进程
  │ ptrace GETREGSET / perf_event_open / getdents64 / read /proc/modules
  ▼
┌─────────────────────────── 内核态（KPM）───────────────────────────┐
│ ptrace_spoof.c    hook __NR_ptrace：拦 GET/SETREGSET，自造假表/校验  │
│ perf_spoof.c      hook __NR_perf_event_open：记录断点到假表           │
│ tracerpid_hide.c 挂 proc_pid_status：改写 TracerPid 数字位（默认装） │
│ stealth_ext.c     fd 打标、文本行过滤、getdents64 过滤、inotify 静默 │
│ drv_hide.c        名字表、路径/行/目录项命中判定                    │
│ stealth_hook_internal.c  register_user_hw_breakpoint 实装内核断点   │
│ bp_spoof.c        符号解析（kallsyms）、状态表、scope/白名单判定      │
└─────────────────────────────────────────────────────────────────┘
```

模块不修改目标进程任何用户态内存，不注入 SO，不创建额外 VMA；隐藏层只改“回答内容”，不改实际状态。

## 仓库结构

```
bp-spoof-kpm/
├── Makefile                  # 交叉编译脚本，产出 bp-spoof.kpm（ELF ET_REL）
├── .github/workflows/build.yml  # CI：ubuntu + aarch64 交叉编译，tag 自动发 release
├── kpm_main.c                # KPM 入口、参数解析、CTL0、安装/卸载
├── bp_spoof.h / bp_spoof.c   # 符号解析、状态表、scope 与白名单、调试能力读取
├── ptrace_spoof.c            # ptrace 断点寄存器查询/写入伪装
├── perf_spoof.c              # perf_event_open 断点注册记录
├── tracerpid_hide.c          # TracerPid 隐藏
├── stealth_ext.c             # fd 打标、maps 抹白、文本/getdents 过滤、inotify
├── drv_hide.c                # 驱动名字表与路径/行/目录项判定
├── stealth_hook_internal.c   # 内核态硬件断点挂载
├── build-notes.md            # 隐藏面加固记录、校验结果与残留边界说明
├── LICENSE
└── README.md
```

## 编译

### 依赖

- 交叉工具链：`aarch64-linux-gnu-gcc` 11.4+（或 `aarch64-none-elf-gcc`）
- KernelPatch 源码（仅需头文件，不编译整个 KP）：

```sh
git clone https://github.com/bmax121/KernelPatch.git --depth 1
```

### 步骤

```sh
export TARGET_COMPILE=aarch64-linux-gnu-
export KP_DIR=../KernelPatch
make -j"$(nproc)"
```

产物：`bp-spoof.kpm`（ELF64 ET_REL，AArch64，1.4.0 为 43 KB）。

仓库带 GitHub Actions，push 到 main 自动编译并上传 artifact，打 `v*` tag 自动发 release。

> 注意：`.kpm` 必须保持 ELF 可重定位（ET_REL），不能用 `objcopy -O binary` 打成裸二进制，否则加载器无法重定位。

## 加载与参数

SukiSU-Nova / APatch 环境用 `ksud`（不存在 `kpatch` 这个二进制）：

```sh
cp /sdcard/bp-spoof.kpm /data/adb/kpm/bp-spoof.kpm

# 1.4.0 默认态：TracerPid + 驱动痕迹隐藏
/data/adb/ksu/bin/ksud kpm load /data/adb/kpm/bp-spoof.kpm ""

# 只关驱动隐藏（回到 1.3.2 的纯 TracerPid 行为）
/data/adb/ksu/bin/ksud kpm load /data/adb/kpm/bp-spoof.kpm "drv=0"

# 追加自己的设备名/模块名
/data/adb/ksu/bin/ksud kpm load /data/adb/kpm/bp-spoof.kpm "mods=mydrv|mydev"

# 需要断点视图伪造时
/data/adb/ksu/bin/ksud kpm load /data/adb/kpm/bp-spoof.kpm "pid=1234 ptrace=1 perf=1"

/data/adb/ksu/bin/ksud kpm control bp-spoof ""        # 回读状态
/data/adb/ksu/bin/ksud kpm control bp-spoof "drv=0"   # 运行中关掉驱动隐藏
/data/adb/ksu/bin/ksud kpm unload bp-spoof
dmesg | grep -i "bp-spoof:"
```

加载后状态串形如：

```
brps=6 wrps=4 dbgver=6 scope=0 allow=1 tracer=-1 ptrace=0 perf=0 hide=0 maps=0 drv=1 mods=13
```

KernelPatch 原生环境把 `ksud kpm` 换成 `kpatch kpm` 即可。

启动日志应出现：

```
bp-spoof: scope=0 allow_cnt=1 tracer=-1 ptrace=0 perf=0 hide=0 maps=0 drv=1 mods=13
bp-spoof: drv hide installed (mods=13)
```

开了对应开关后才会多出：

```
bp-spoof: ptrace hook installed
bp-spoof: perf_event_open hook installed
bp-spoof: TracerPid hidden
```

## 隐藏层说明

四层都走 syscall 层，不 hook 内核 text、不写目标进程内存，卸载即恢复。

1. **maps 路径抹白**（`maps=1`）：只对模块加载**之后**打开的 `/proc/*/maps`、`/proc/*/smaps` 生效（fd 在 `openat` 的 after hook 里打标，`read`/`pread64` 的 after hook 里改写用户缓冲区）。抹的是“路径字段到行尾”，行结构、地址范围、权限、inode 全部保留。
2. **工具路径隐藏**（`hide=1`）：命中返回 `-ENOENT` 而不是 `-EACCES`，因为后者本身就是强信号。
3. **inotify 静默**（`hide=1`）：返回假 wd，避免 `inotify_add_watch` 失败被当成“有人动了内核”的证据。
4. **驱动痕迹隐藏**（`drv=1`）：
   - 路径层：`/dev/<name>`、`/sys/module/<name>[/...]`、`/sys/class/misc/<name>[/...]`、`/sys/devices/virtual/misc/<name>[/...]` 连带 `(deleted)` 后缀，统一返 `-ENOENT`；
   - 文本层：`/proc/modules` 看行首模块名，`/proc/kallsyms` 看行尾 `[module]`，`/proc/misc` 和 `/proc/devices` 看第二字段，`/dev/kmsg` 看 `name:` 前缀；命中整行删除，read 返回值同步缩短；
   - 目录层：`getdents64` 对 `/dev`、`/sys/module`、`/sys/class/misc` 的返回缓冲做条目删除，调用方 `readdir` 根本看不到这个名字。

名字表默认 13 条（`linyu/linyurw/zerorw/TearGame/paradise/Paradise/kairos/Kairos/tear/Tear/QX/twt/TWT`），可用 `mods=` 追加。匹配是**整名精确比较**，不会误伤 `/dev/zero` 这类标准节点。

## 边界与残留

以下几项属于物理层或设计取舍，本模块无法消除：

1. **命中时序**：断点命中会进入一次 debug exception，比正常执行多几百纳秒到几微秒；cycle 级计时可能测出。
2. **槽位占用**：挂载的断点占用 1 个真实硬件槽；检测方占满全部槽位验证时可能少成功一个，4 槽设备上风险更高。
3. **root 调用方默认放行**：`allow=0` 让 root 全放行，drv 层同样跳过 root；检测程序若以 root 运行会直接看穿。去掉 `allow=0` 只留精确 uid，代价是管理器自己也看不见这些文件。
4. **驱动本身仍在内核**：drv 层只改“名字可见性”，不改模块注册、不卸驱动。能拿到 fd 直接 ioctl 的进程（比如管理端）依旧可用。
5. **inode 未变**：按 inode/设备号直接开 `/proc/self/fd/N` 或 `open_by_handle_at` 的路径不经过名字，仍可访问。
6. **跨 read 边界的半行**：文本过滤按每次 `read` 的缓冲做行切分，`/proc/kallsyms` 这种大文件如果对方按 4KB 分块读，恰好被切断的模块符号行可能漏掉。小文件（modules/misc/devices）通常一次读完，不受影响。
7. **`syslog(2)` 未覆盖**：`/dev/kmsg` 的 read 被过滤了，但直接调 `syslog(SYSLOG_ACTION_READ_ALL)` 的路径没 hook，dmesg 仍可能看到驱动 printk。
8. **`read` 是热路径**：`drv=1` 会让所有进程的每次 `read` 多一次 fd 查表，这是它默认值需要权衡的原因。
9. **maps 抹白只改名字**：`r-xp` 行本身还在，按“可执行但无路径”结构特征筛仍可能捞出候选。

更多加固细节与校验结果见 [build-notes.md](build-notes.md)。

## 踩过的坑

**加载报 `Exec format error (os error 8)`**：`-ENOEXEC` 在 KP 加载器里只有两个来源，不支持的 RELA 类型、或者重定位溢出。实际是后者：GCC 在 `-O2` 下把 512 字节数组拷贝循环自动改写成 `memcpy`/`memset` 调用，在 ET_REL 里形成 `R_AARCH64_CALL26` 到未定义内核符号的重定位，加载时用内核地址算 PC 相对偏移，超出 ±128MB 触发 `overflow:` 分支。

修法：CFLAGS 加 `-fno-builtin -fno-tree-loop-distribute-patterns`。验证方式是对比 `nm -u` 与 `readelf -r | grep CALL26` 的目标集合，必须与已知可加载的旧版本一致。

**管理器吞掉真因**：SukiSU-Nova / APatch 管理器把 `ksud kpm load` 的 stderr 整个丢弃，界面只显示“命令被拒绝，请检查内核支持情况和 Root 权限”。定位时直接跑 `ksud kpm load <path> ""`，真实错误码立刻就出来了。

**`ctl0` 参数下标**：`"hide=1"` 里等号在索引 4 而不是 5，1.3.1 之前的判断写成 `[5] == '='`，导致 `hide=`/`maps=` 从未生效。改参数解析时用 `"key="` 整体前缀匹配。

**定长数组宽度**：`/sys/devices/virtual/misc/` 是 25 字节，父目录表如果按 24 字节定长会被截断成 23 字节 + `\0`，前缀永远匹配不上，而且只报一个 `initializer-string too long` 警告。

## 致谢

- [bmax121/KernelPatch](https://github.com/bmax121/KernelPatch)：KPM 机制与导出接口
- [xiaojianbang-stealth-hook](https://github.com/xiaojianbang8888/xiaojianbang-stealth-hook)：HWBP 无痕 Hook 方案参考

## License

GPL-2.0-or-later（随 KernelPatch 许可证）。
