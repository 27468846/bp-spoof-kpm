# bp-spoof-kpm

> ARM64 硬件断点（HWBP）伪装层 + 进程视图隐藏层，基于 [KernelPatch](https://github.com/bmax121/KernelPatch) KPM 机制，配套 [xiaojianbang-stealth-hook](https://github.com/xiaojianbang8888/xiaojianbang-stealth-hook) 使用。

在内核态拦截 `ptrace(PTRACE_GETREGSET/SETREGSET, NT_ARM_HW_BREAK / NT_ARM_HW_WATCH)` 与 `perf_event_open` 的断点查询/注册请求，向检测方返回伪造的硬件调试寄存器视图，并隐藏目标进程的 `TracerPid`；1.3.0 起额外提供 maps 路径抹白、工具文件路径隐藏、inotify 自监视静默三层视图伪装。

- **模块类型**：KPM（KernelPatch Module，运行时注入内核，可动态卸载）
- **架构**：仅 ARM64（armv8-a）
- **内核要求**：3.18 – 6.6（理论范围），需开启 `CONFIG_KALLSYMS=y`、`CONFIG_KALLSYMS_ALL=y`
- **KP 版本**：≥ 0.13
- **当前版本**：1.3.0

## 版本

| 版本 | 内容 |
|---|---|
| 1.2.0 | ptrace/perf 断点视图伪造、TracerPid 隐藏、按 tid 状态表 |
| 1.3.0 | 新增 `stealth_ext`：maps/smaps 注入库路径抹白、工具文件路径隐藏、inotify 静默；`ctl0` 增 `hide=0/1` 运行时开关 |

## 特性

- **GET 一律自造假表**：scope 内进程读取断点寄存器时，请求不再落到底层内核，直接返回本模块维护的假表（空表即空），避免泄露真实硬件断点快照。
- **`dbg_info` 按真实公式伪造**：从 `ID_AA64DFR0_EL1` 读取 `DebugVer / BRPs / WRPs`，优先调用内核 `hw_breakpoint_slots()` 取 sanitised 值，按 `(DebugVer << 8) | slots` 拼装，与 `arch/arm64/kernel/ptrace.c` 行为一致。
- **错误码对齐内核**：超出硬件槽位返回 `-ENOSPC`；槽位内已启用的控制字按执行/观察断点规则校验，非法值返回 `-EINVAL`。
- **按 tid 维护状态**：每线程一份 16 槽稠密数组，scope 判定走 tgid，主线程、子线程、`pid=0` 调用均可正确归类。
- **TracerPid 隐藏**：hook `proc_pid_status`，在 `/proc/<pid>/status` 输出中把 `TracerPid:` 数字位原地改写为 `0`（长度不变，不破坏 `seq_file` 布局），仅对 scope 内进程生效。
- **maps / smaps 路径抹白**（1.3.0）：打开 `/proc/*/maps`、`/proc/*/smaps` 时在 fd 表打标记，`read`/`pread64` 返回后把含 `gadget`/`zygisk`/`riru`/`lspd`/`xposed`/`kpatch`/`tramp`/`kpm` 的行，从路径字段起整段抹成空格 —— 行仍在、地址/权限/偏移/inode 均在，只是看起来像一条匿名映射。
- **工具路径隐藏**（1.3.0）：`openat`/`faccessat`/`faccessat2`/`newfstatat`/`statx`/`readlinkat` 命中 `/data/adb/kpatch`、`.kpm`、`tramp_ctl`、`/data/local/tmp/pp` 返回 `-ENOENT`，`allow=` 白名单（默认含 uid 0）放行。
- **inotify 静默**（1.3.0）：`inotify_add_watch` 命中受保护路径或库名时，不注册也不报错，直接返回一个自增的假 wd —— 调用方看到“监视成功”，但事件永远不会来。
- **静默命中**：断点命中只累加计数，不写 dmesg，避免日志成为检测痕迹。

## 工作原理

```
检测进程
  │ ptrace GETREGSET / perf_event_open
  ▼
┌─────────────────────────── 内核态（KPM）───────────────────────────┐
│ ptrace_spoof.c    hook __NR_ptrace：拦 GET/SETREGSET，自造假表/校验  │
│ perf_spoof.c      hook __NR_perf_event_open：记录断点到假表           │
│ tracerpid_hide.c 挂 proc_pid_status：改写 TracerPid 数字位          │
│ stealth_ext.c      maps 路径抹白 / 路径返 ENOENT / inotify 静默      │
│ stealth_hook_internal.c  register_user_hw_breakpoint 实装内核断点   │
│ bp_spoof.c        符号解析（kallsyms）、状态表、scope/白名单判定      │
└──────────────────────────────────────────────────────────────────┘
```

模块不修改目标进程任何用户态内存，不注入 SO，不创建额外 VMA；断点仅通过内核 `register_user_hw_breakpoint` 挂载，隐藏层只改“回答内容”，不改实际状态。

## 仓库结构

```
bp-spoof-kpm/
├── Makefile                  # 交叉编译脚本，产出 bp-spoof.kpm（ELF ET_REL）
├── kpm_main.c                # KPM 入口、参数解析、CTL0、安装/卸载
├── bp_spoof.h / bp_spoof.c   # 符号解析、状态表、scope 与白名单、调试能力读取
├── ptrace_spoof.c            # ptrace 断点寄存器查询/写入伪装
├── perf_spoof.c              # perf_event_open 断点注册记录
├── tracerpid_hide.c          # TracerPid 隐藏
├── stealth_ext.c             # maps 路径抹白、工具路径隐藏、inotify 静默（1.3.0）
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

产物：`bp-spoof.kpm`（ELF64 ET_REL，AArch64）。

> 注意：`.kpm` 必须保持 ELF 可重定位（ET_REL），不能用 `objcopy -O binary` 打成裸二进制，否则加载器无法重定位。

## 加载与参数

```sh
cp /sdcard/bp-spoof.kpm /data/local/tmp/
chmod 644 /data/local/tmp/bp-spoof.kpm

# 隐藏层 + 目标断点（tracer 默认随 scope 自动开启）
kpatch kpm load /data/local/tmp/bp-spoof.kpm "pid=1234 addr=0x7a1b2c3d4"

# 只开隐藏层，不挂断点
kpatch kpm load /data/local/tmp/bp-spoof.kpm "pid=1234 hide=1"

# 显式控制 TracerPid 隐藏
kpatch kpm load /data/local/tmp/bp-spoof.kpm "pid=1234 tracer=1"

kpatch kpm ctl bp-spoof            # 回读 brps/wrps/dbgver/scope/allow/hide
kpatch kpm ctl bp-spoof hide=0     # 运行时关掉隐藏层（钩子保留但空转）
kpatch kpm ctl bp-spoof hide=1     # 再打开
kpatch kpm unload bp-spoof
dmesg | grep -i bp-spoof
```

| 参数 | 含义 |
|---|---|
| `pid=` | 十进制，目标 tgid，同时作为默认 scope |
| `addr=` / `offset=` | 十六进制，绝对用户态 VA |
| `scope=` | 只对该 tgid 的 ptrace / perf / status 生效 |
| `allow=` | 可重复，白名单 uid；默认含 `0`（root / AGG 放行） |
| `tracer=` | `1` 隐藏 TracerPid，`0` 关闭；默认有 scope 即开启 |
| `hide=` | `1` 启用 maps/路径/inotify 隐藏层（默认），`0` 关闭 |

`ctl0` 返回示例：

```
brps=6 wrps=4 dbgver=6 scope=1234 allow=1 hide=1
```

启动日志应出现：

```
bp-spoof: brps=6 wrps=4 dbgver=6 dbg_info=0x606/0x604
bp-spoof: ptrace hook installed
bp-spoof: perf_event_open hook installed
bp-spoof: TracerPid hidden
bp-spoof: stealth_ext installed
```

## 隐藏层（1.3.0）说明

三层都走 syscall 层，不 hook 内核 text、不写目标进程内存，卸载即恢复。

1. **maps 路径抹白**：只对模块加载**之后**打开的 `/proc/*/maps`、`/proc/*/smaps` 生效（fd 在 `openat` 的 after hook 里打标，`read`/`pread64` 的 after hook 里改写用户缓冲区）。抹的是“路径字段到行尾”，所以行结构、地址范围、权限、inode 全部保留。
2. **工具路径隐藏**：命中返回 `-ENOENT` 而不是 `-EACCES`，因为后者本身就是强信号。`allow=` 白名单默认含 uid 0，管理器与 root shell 不受影响。
3. **inotify 静默**：返回假 wd，避免 `inotify_add_watch` 失败被当成“有人动了内核”的证据。

## 边界与残留

以下几项属于物理层或设计取舍，本模块无法消除：

1. **命中时序**：断点命中会进入一次 debug exception，比正常执行多几百纳秒到几微秒；cycle 级计时可能测出，只能靠减少命中规避。
2. **槽位占用**：挂载的断点占用 1 个真实硬件槽；检测方占满全部槽位验证时可能少成功一个，4 槽设备上风险更高。
3. **root 调用方默认放行**：检测程序若以 root 运行会直接看穿；必要时去掉 `allow=0`，只保留精确 uid。
4. **AGG 进程自身可见**：挂载工具进程在 `ps` 与 `/proc/<agg_pid>` 中仍可见，进程隐藏需另做模块。
5. **映射仍存在**：maps 抹白只改名字，`r-xp` 行本身还在。按“可执行但无路径”结构特征筛仍可能捞出候选；要彻底干净得上 `show_map_vma` hook，需要按具体内核的 `vm_area_struct` 偏移计算，写错即加载死机。
6. **`read` 是热路径**：对所有进程的每次 `read` 都会跑一次 1024 字节数组查表，有固定开销；嫌重就 `ctl0 hide=0`。

更多加固细节与校验结果见 [build-notes.md](build-notes.md)。

## 踩过的坑

**加载报 `Exec format error (os error 8)`**：`-ENOEXEC` 在 KP 加载器里只有两个来源，不支持的 RELA 类型、或者重定位溢出。实际是后者：GCC 在 `-O2` 下把 512 字节数组拷贝循环自动改写成 `memcpy`/`memset` 调用，在 ET_REL 里形成 `R_AARCH64_CALL26` 到未定义内核符号的重定位，加载时用内核地址算 PC 相对偏移，超出 ±128MB 触发 `overflow:` 分支。

修法：CFLAGS 加 `-fno-builtin -fno-tree-loop-distribute-patterns`，让编译器不再生成这两个调用。验证方式是对比 `nm -u` 与 `readelf -r | grep CALL26` 的目标集合，必须与已知可加载的旧版本一致。

**另一条经验**：SukiSU-Nova / APatch 管理器把 `ksud kpm load` 的 stderr 整个丢弃，界面只显示“命令被拒绝，请检查内核支持情况和 Root 权限”。定位时直接跑 `/data/adb/ksu/bin/ksud kpm load <path> ""`，真实错误码立刻就出来了。

## 致谢

- [bmax121/KernelPatch](https://github.com/bmax121/KernelPatch)：KPM 机制与导出接口
- [xiaojianbang-stealth-hook](https://github.com/xiaojianbang8888/xiaojianbang-stealth-hook)：HWBP 无痕 Hook 方案参考

## License

GPL-2.0-or-later（随 KernelPatch 许可证）。
