# bp-spoof-kpm

> ARM64 硬件断点（HWBP）伪装层，基于 [KernelPatch](https://github.com/bmax121/KernelPatch) KPM 机制，配套 [xiaojianbang-stealth-hook](https://github.com/xiaojianbang8888/xiaojianbang-stealth-hook) 使用。

在内核态拦截 `ptrace(PTRACE_GETREGSET/SETREGSET, NT_ARM_HW_BREAK / NT_ARM_HW_WATCH)` 与 `perf_event_open` 的断点查询/注册请求，向检测方返回伪造的硬件调试寄存器视图，并隐藏目标进程的 `TracerPid`，掩盖内核态挂载的硬件断点痕迹。

- **模块类型**：KPM（KernelPatch Module，运行时注入内核，可动态卸载）
- **架构**：仅 ARM64（armv8-a）
- **内核要求**：3.18 – 6.6（理论范围），需开启 `CONFIG_KALLSYMS=y`、`CONFIG_KALLSYMS_ALL=y`
- **KP 版本**：≥ 0.13
- **当前版本**：1.2.0

## 特性

- **GET 一律自造假表**：scope 内进程读取断点寄存器时，请求不再落到底层内核，直接返回本模块维护的假表（空表即空），避免泄露真实硬件断点快照。
- **`dbg_info` 按真实公式伪造**：从 `ID_AA64DFR0_EL1` 读取 `DebugVer / BRPs / WRPs`，优先调用内核 `hw_breakpoint_slots()` 取 sanitised 值，按 `(DebugVer << 8) | slots` 拼装，与 `arch/arm64/kernel/ptrace.c` 行为一致。
- **错误码对齐内核**：超出硬件槽位返回 `-ENOSPC`；槽位内已启用的控制字按执行/观察断点规则校验，非法值返回 `-EINVAL`。
- **按 tid 维护状态**：每线程一份 16 槽稠密数组，scope 判定走 tgid，主线程、子线程、`pid=0` 调用均可正确归类。
- **TracerPid 隐藏**：hook `proc_pid_status`，在 `/proc/<pid>/status` 输出中把 `TracerPid:` 数字位原地改写为 `0`（长度不变，不破坏 `seq_file` 布局），仅对 scope 内进程生效。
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
│ stealth_hook_internal.c  register_user_hw_breakpoint 实装内核断点   │
│ bp_spoof.c        符号解析（kallsyms）、状态表、scope/白名单判定      │
└──────────────────────────────────────────────────────────────────┘
```

模块不修改目标进程任何用户态内存，不注入 SO，不创建额外 VMA；断点仅通过内核 `register_user_hw_breakpoint` 挂载。

## 仓库结构

```
bp-spoof-kpm/
├── Makefile                  # 交叉编译脚本，产出 bp-spoof.kpm（ELF ET_REL）
├── kpm_main.c                # KPM 入口、参数解析、CTL0、安装/卸载
├── bp_spoof.h / bp_spoof.c   # 符号解析、状态表、scope 与白名单、调试能力读取
├── ptrace_spoof.c            # ptrace 断点寄存器查询/写入伪装
├── perf_spoof.c              # perf_event_open 断点注册记录
├── tracerpid_hide.c          # TracerPid 隐藏
├── stealth_hook_internal.c    # 内核态硬件断点挂载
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

# 显式控制 TracerPid 隐藏
kpatch kpm load /data/local/tmp/bp-spoof.kpm "pid=1234 tracer=1"
kpatch kpm load /data/local/tmp/bp-spoof.kpm "pid=1234 tracer=0"

kpatch kpm ctl bp-spoof      # 回读 brps/wrps/dbgver/dbg_info/scope/allow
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

启动日志应出现：

```
bp-spoof: brps=6 wrps=4 dbgver=6 dbg_info=0x606/0x604
bp-spoof: ptrace hook installed
bp-spoof: perf_event_open hook installed
bp-spoof: TracerPid hidden
```

## 边界与残留

以下几项属于物理层或设计取舍，本模块无法消除：

1. **命中时序**：断点命中会进入一次 debug exception，比正常执行多几百纳秒到几微秒；cycle 级计时可能测出，只能靠减少命中规避。
2. **槽位占用**：挂载的断点占用 1 个真实硬件槽；检测方占满全部槽位验证时可能少成功一个，4 槽设备上风险更高。
3. **root 调用方默认放行**：检测程序若以 root 运行会直接看穿；必要时去掉 `allow=0`，只保留精确 uid。
4. **AGG 进程自身可见**：挂载工具进程在 `ps` 与 `/proc/<agg_pid>` 中仍可见，进程隐藏需另做模块。

更多加固细节与校验结果见 [build-notes.md](build-notes.md)。

## 致谢

- [bmax121/KernelPatch](https://github.com/bmax121/KernelPatch)：KPM 机制与导出接口
- [xiaojianbang-stealth-hook](https://github.com/xiaojianbang8888/xiaojianbang-stealth-hook)：HWBP 无痕 Hook 方案参考

## License

GPL-2.0-or-later（随 KernelPatch 许可证）。
