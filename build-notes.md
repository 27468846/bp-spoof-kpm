# bp-spoof.kpm v1.2.0 — 隐藏面加固

## 产物

| 文件 | 说明 |
|---|---|
| `bp-spoof.kpm` | 20,920 字节，ELF64 ET_REL，AArch64 |
| `bp-spoof-src.zip` | 全套源码 + Makefile |

sha256：`43564c0cd6fe644d44cb426ed8eb462c4486bfe5cf9cceec735dfdab9f851abe`

编译：`aarch64-linux-gnu-gcc` 11.4.0 + KP 头 v0.13.9，零 warning / 零 error。

---

## 一、v1.1 的隐藏漏洞（全部已堵）

### 1. GETREGSET 会直通 —— 最致命

v1.1 的逻辑是「没查到该 pid 的假表就放行」。问题是反作弊第一次读寄存器时**根本还没有假表**，请求直接进内核，返回的是一份**真实的硬件寄存器快照**：

- 我们自己用 `register_user_hw_breakpoint` 装的那条断点（它被内核记在 `thread.debug.hbp_break[]`，`ptrace_hbp_get_addr` 会读出来）
- AGG 用 root 装进去的断点

反作弊只要 `ptrace(PTRACE_GETREGSET, tid, NT_ARM_HW_BREAK, &iov)` 读一次，就能看到 1~2 条不属于自己的断点，直接判定被调试。

v1.2：**只要目标在 scope 内，GET 一律拦下自己生成**，永远不落到底层 syscall。假表为空就是空。

### 2. `dbg_info` 伪造错误 —— 一眼假

v1.1 写的是 `dbg_info = bps | (wps << 8)`。真实内核（`arch/arm64/kernel/ptrace.c` `ptrace_hbp_get_resource_info()`）是：

```c
u32 reg = 0;
reg |= debug_monitors_arch();   /* ID_AA64DFR0_EL1[7:4]，典型值 6 */
reg <<= 8;
reg |= num;                      /* hw_breakpoint_slots(TYPE_INST/DATA) */
```

也就是 **高字节是 DebugVer（调试架构版本），低字节才是槽位数**。一台典型 ARMv8.2 机器（6 断点 / 4 观察点 / DebugVer=6）真实值是 `0x606` / `0x604`，而 v1.1 返回 `0x06` / `0x0400`——任何认真比对 `dbg_info` 的检测都会命中。

v1.2 直接读 `ID_AA64DFR0_EL1`（`BRPs[15:12]`、`WRPs[23:20]` 各自 +1，`DebugVer[7:4]`），并优先调用内核自己的 `hw_breakpoint_slots()`（符号可达时）拿 sanitised 值，按真实公式拼回去。

### 3. 溢出探测返回码不对

真实内核里，往第 N+1 个槽写断点会走到 `register_user_hw_breakpoint()` 失败，返回 **-ENOSPC**。v1.1 写 7 个、8 个都返回 0——「能写进去的比真机多」本身就是一个强指纹。

v1.2：`pairs > slots` 直接 `-ENOSPC`；槽位内 `enabled` 的 ctrl 还会校验：
- `NT_ARM_HW_BREAK`：`type` 字段必须 0（execute），`len` 必须 4，地址必须 4 字节对齐，否则 `-EINVAL`
- `NT_ARM_HW_WATCH`：`type != 0`，`len ∈ {1,2,4,8}`
- `ctrl` bit0 = 0（disabled）时不做校验，与内核 `ptrace_hbp_fill_attr_ctrl()` 的提前返回一致

### 4. 状态按 pid 存、不是按 tid

`ptrace` 的第二个参数是 **tid**。反作弊逐线程读（`/proc/<pid>/task/*`）时，v1.1 用 pid 键会串味，而且不同线程共用一张表 → 读到的内容互相污染。

v1.2 改成 **每 tid 一份、16 槽稠密数组**（完全对齐内核 `thread.debug.hbp_break[16]`），scope 判定走 **tgid**（`__task_pid_nr_ns(task, PIDTYPE_TGID)`），所以主线程、子线程、`pid=0` 的调用都能正确归类。

### 5. TracerPid —— 断点藏得再好也白搭

AGG 一旦 attach 游戏，游戏自己读 `/proc/self/status` 就能看到：

```
TracerPid:	12345
```

这一条跟硬件断点毫无关系，任何反作弊都会查。

v1.2 新增 `tracerpid_hide.c`：挂 `proc_pid_status`，在 `before` 记下 `seq_file->count`，在 `after` 扫新增的缓冲区，把 `TracerPid:\t<数字>` 的数字位原地改写成 `0`（长度不变，不破坏 seq_file 布局）。只对 scope 内的进程生效。

### 6. dmesg 噪声

v1.1 每命中一次断点就 `logkd` 一行。虽然 dmesg 普通 app 读不到，但 root 检测工具能读，日志本身就是痕迹。

v1.2：命中只累加计数，不输出。

---

## 二、参考仓库里那几处不能照抄

| 点 | 参考实现 | 内核真实行为 | 处理 |
|---|---|---|---|
| `dbg_info` | 硬编码 `max_count`（6/4） | `(DebugVer<<8) \| slots` | 按真实公式算 |
| overflow 判定 | 用 `iov_len` 推算请求槽数 | regset 固定 264 字节，按 slot 逐个 `register` 失败才 -ENOSPC | 按 slot 数 + 真实错误码 |
| `dbg_info` 的 watch 分支 | 同一个 `max_count` | `TYPE_DATA` 单独取 `get_num_wrps()` | 分开取 |
| 状态键 | tid（正确） | tid | 采纳 |
| 拦截时机 | 始终拦截（正确） | — | 采纳 |

`maps_hide.c` / `ghost_mem.c` / `pte_hook.c` 三个没抄：它们是为「改了目标进程内存 / 注入了 DBI 引擎」准备的。bp-spoof 只在**内核态挂 perf 计数器**，一行用户内存都没动，`/proc/pid/maps` 里没有任何多余 VMA，不需要那层伪装。

---

## 三、加载

```sh
cp /sdcard/bp-spoof.kpm /data/local/tmp/
chmod 644 /data/local/tmp/bp-spoof.kpm

# 隐藏层 + 目标断点（tracer 默认随 scope 自动开启）
kpatch kpm load /data/local/tmp/bp-spoof.kpm "pid=1234 addr=0x7a1b2c3d4"

# 显式控制 TracerPid 隐藏
kpatch kpm load /data/local/tmp/bp-spoof.kpm "pid=1234 tracer=1"
kpatch kpm load /data/local/tmp/bp-spoof.kpm "pid=1234 tracer=0"

kpatch kpm ctl bp-spoof          # 回读 brps/wrps/dbgver/dbg_info/scope/allow
kpatch kpm unload bp-spoof
dmesg | grep -i bp-spoof
```

参数：

| 参数 | 含义 |
|---|---|
| `pid=` | 十进制，目标 tgid（同时作为默认 scope） |
| `addr=` / `offset=` | 十六进制，绝对用户态 VA |
| `scope=` | 只对该 tgid 的 ptrace/perf/status 生效 |
| `allow=` | 可重复，白名单 uid，默认含 `0`（root / AGG 放行） |
| `tracer=` | `1` 隐藏 TracerPid，`0` 关闭；默认：有 scope 就开 |

启动日志应当出现：

```
[+] KP I bp-spoof: brps=6 wrps=4 dbgver=6 dbg_info=0x606/0x604
[+] KP I bp-spoof: ptrace hook installed
[+] KP I bp-spoof: perf_event_open hook installed
[+] KP I bp-spoof: TracerPid hidden
```

`brps/wrps/dbgver` 就是你机器的真实值，`kpatch kpm ctl bp-spoof` 可以随时回读核对。

---

## 四、校验

| 项目 | 结果 |
|---|---|
| ELF | `ET_REL` / `EM_AARCH64` / 64bit LE ✅ |
| `.kpm.info` | `name=bp-spoof version=1.2.0` ✅ |
| `user_hwdebug_state` 尺寸 | `_Static_assert(... == 264)` 编译期通过 ✅ |
| 未定义符号 | 17 个，全部在 KP 182 项导出表内 ✅ |
| 重定位 | 8 种，全在 `relo.c` 支持列表 ✅ |
| 浮点/SIMD | 0 条 ✅ |
| 栈保护 | 无 ✅ |

---

## 五、这版仍然藏不住的三件事

1. **命中时序**。硬件断点命中会进一次 debug exception，比正常执行多几百纳秒到几微秒。反作弊如果对目标函数做 cycle 级计时，能测出来。这是物理层，改不掉，只能靠少命中。
2. **槽位占用**。我们那条断点占 1 个真实硬件槽。反作弊如果尝试把 N 个槽全占满来验证"有没有别人在用"，会少成功一个。设备 6 槽时一般测不出来，4 槽的机器上有风险。
3. **root 调用方**默认放行。反作弊若以 root 运行（极少见），会直接看穿。那种场景把 `allow=0` 去掉、只留精确 uid。
4. **AGG 进程本身**在 `ps` 里可见，`/proc/<agg_pid>` 也在。这是 AGG 自己的问题，要藏得另做进程隐藏（Kairos 里那套 `Hide_Pid` 就是干这个的，需要的话我按同样方式移植进来）。
