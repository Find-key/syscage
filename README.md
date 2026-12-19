# syscage

轻量级 Linux 二进制安全分析与 seccomp 沙箱透视工具。

拿到一个 Linux 可执行文件或 CTF 附件时，用两条命令即可快速看清它的**安全加固状态**和**运行期 seccomp 沙箱规则**：

- **`syscage checksec`** — 静态体检单个或多个 ELF 文件（支持 `-r` 容错目录递归扫描），汇总 14 项 ELF 信息、安全加固、风险特征与架构静态属性标记，用颜色区分状态并支持 `--json` 输出。
- **`syscage checkbox`** — 通过 `ptrace`（`PTRACE_SEIZE`）运行并跟踪目标程序及其派生进程/线程，捕获 `prctl` / `seccomp`（含 x32 ABI）安装的过滤规则与严格模式，沿控制流反汇编 cBPF 规则，并按内核返回值准确区分已生效、监听描述符、TSYNC 同步冲突与常规错误；支持 `--timeout`、`--json` 与 `--keep-running`。

---

## 安装

### 方式一：下载预编译二进制（推荐）

前往 [GitHub Releases](https://github.com/Find-key/syscage/releases) 下载对应版本的 `syscage-*-linux-x86_64.tar.gz`，解压即可使用：

```sh
tar -xzf syscage-*-linux-x86_64.tar.gz
chmod +x syscage
./syscage --help
```

如需全局调用，可将其移动到 `PATH` 目录（例如 `~/.local/bin/` 或 `/usr/local/bin/`）。

### 方式二：从源码安装

需要已安装 Rust 1.77+ 工具链（`cargo`）：

```sh
git clone https://github.com/Find-key/syscage.git
cd syscage
cargo install --path .
```

---

## 快速上手

```sh
# 查看帮助
syscage --help

# 检查 ELF 文件的安全加固项（支持多文件、-r 目录递归、--json / --no-color / --color <auto|always|never>）
syscage checksec <elf...>
syscage checksec -r --json ./bin_dir

# 捕获并解析目标程序的 seccomp 规则（默认首个规则生效后终止，支持 --keep-running / --timeout / --json / --color）
syscage checkbox <binary> [-- <args...>]
syscage checkbox --keep-running --timeout 5 <binary> [-- <args...>]
syscage checkbox --json <binary> [-- <args...>]
```

---

## 功能详解

### 1. `checksec` — 查看二进制安全保护

```sh
$ syscage checksec /bin/ls
File: /bin/ls
Arch:          amd64-64-little
RELRO:         Full RELRO
SHSTK:         Marked
IBT:           Marked
PAC:           N/A
BTI:           N/A
Canary:        Enabled
NX:            Enabled
PIE:           Enabled
FORTIFY:       Enabled
RPATH:         Disabled
RUNPATH:       Disabled
Stripped:      Enabled
RWX:           Disabled
```

#### 如何看懂颜色与结果

- **绿色**：安全或已声明状态（如 `Full RELRO` / `NX` / `PIE` / `Canary` 为 `Enabled`，静态属性标记为 `Marked`，或未发现 `RPATH` / `RUNPATH` / `RWX` 风险）
- **红色**：存在安全风险或显式清零（如缺失关键保护、静态属性位显式为 0 的 `Cleared`，或检测到 `RPATH` / `RUNPATH` / `RWX` 可写可执行段）
- **黄色**：部分防护、未声明或无法判定（如 `Partial RELRO`、`Unknown`，或静态属性标记为 `Not Declared` / `Invalid`）
- **无色**：纯信息或不适用项（`Arch`、`Stripped`、非对应架构上的 `N/A`）

#### 检查项说明

以下 14 项输出同时包含基础信息（`Arch`、`Stripped`）、安全加固项、风险项与架构相关静态属性标记：

| 项目 | 说明 |
| :--- | :--- |
| `Arch` | 目标架构、位宽与字节序（如 `amd64-64-little`） |
| `RELRO` | 重定位表只读保护（`Full RELRO` / `Partial RELRO` / `No RELRO`） |
| `SHSTK` / `IBT` | x86 / x86-64 Intel CET 静态 ELF GNU 属性标记（解析 `PT_GNU_PROPERTY` / `PT_NOTE` / `.note.gnu.property`）；仅反映二进制静态声明，不保证运行时硬件与内核实际启用 |
| `PAC` / `BTI` | AArch64 静态 ELF GNU 属性标记（PAC 属 Armv8.3-A，BTI 属 Armv8.5-A）；PAC 标记可被工具链省略，均仅反映静态声明，不保证运行时实际启用 |
| `Canary` | 栈溢出金丝雀保护（无符号的静态或 `-static-pie` 二进制显示 `Unknown`） |
| `NX` | 栈不可执行保护（防止栈上直接执行 Shellcode） |
| `PIE` | 地址空间随机化支持；普通共享库显示 `DSO`，未开启时显示固定加载基址（如 `Disabled (base 0x400000)`） |
| `FORTIFY` | 常见内存/字符串操作函数的编译期边界加固（无符号静态/`-static-pie` 二进制显示 `Unknown`） |
| `RPATH` / `RUNPATH` | 硬编码动态库搜索路径（开启时可能存在库劫持风险） |
| `Stripped` | 是否剥离符号表（信息项，辅助判断逆向难度） |
| `RWX` | 是否存在同时可写且可执行的 `PT_LOAD` 段（开启时存在注入执行风险） |

##### 静态特征标记语义（`SHSTK` / `IBT` / `PAC` / `BTI`）与 JSON 兼容性说明

终端与 `--json` 对上述 4 项统一输出以下 5 种静态状态（对同类多条合法记录取按位交集，损坏记录不会折叠为零）：

- `Marked`：存在对应 `GNU_PROPERTY_*_FEATURE_1_AND` 属性且该特征位为 `1`（仅静态标记，不等价于运行时已生效）
- `Cleared`：存在对应属性记录，且该特征位为 `0`
- `Not Declared`：目标架构适用，但未在 ELF 中找到对应属性声明
- `N/A`：该特征不适用于当前 ELF 架构（如在 x86-64 上检查 `PAC`/`BTI`）
- `Invalid`：GNU 属性段/Note 存在截断、越界、非法对齐或长度错误，无法判定

> **兼容性提示**：相较于 `v1.2.0`，`checksec --json` 中 `shstk` / `ibt` / `pac` / `bti` 的枚举值已由 `Enabled`/`Disabled`/`Unknown` 细化为 `Marked`/`Cleared`/`Not Declared`/`N/A`/`Invalid`；批量或 `-r` 扫描遇到单个无权限目录或损坏 ELF 时会继续输出其余合法文件的完整报告，并在 `stderr` 汇报错误后以非零状态码退出。

---

### 2. `checkbox` — 透视 seccomp 沙箱规则

运行目标程序，捕获它在运行过程中安装的 seccomp 过滤器。若目标程序需要命令行参数，请放在 `--` 之后：

```sh
$ syscage checkbox ./challenge -- arg1 arg2
[*] Executing: ./challenge
[*] With args: ["arg1", "arg2"]
Monitoring child process PID: 12345

=== Seccomp filter detected ===
Source: seccomp(SECCOMP_SET_MODE_FILTER, flags=0x5 [TSYNC, LOG])

 line  CODE  JT   JF      K           COMMENT
==============================================================
 0000: 0x20 0x00 0x00 0x00000004  A = arch
 0001: 0x15 0x00 0x01 0xc000003e  if (A != ARCH_X86_64) goto 0003
 0002: 0x06 0x00 0x00 0x7fff0000  return ALLOW
 0003: 0x06 0x00 0x00 0x00000000  return KILL
Status: loaded
Stopping tracee after filter installation
```

#### 输出说明

- **颜色高亮**：在终端中自动按语义着色（标题青色、`ALLOW`/`loaded` 绿色、`KILL`/`failed` 红色、`ERRNO`/`TRAP`/`strict` 黄色）；重定向到管道或设置非空 `NO_COLOR` 时自动关闭，可用 `--color always` / `--no-color` 手动控制。
- **`PID`**：如果是由子进程或工作线程安装的过滤器，会额外标出对应的进程/线程 ID。
- **`Source`**：安装方式（`prctl(PR_SET_SECCOMP)`、`seccomp(SECCOMP_SET_MODE_FILTER)` 及 `SECCOMP_MODE_STRICT` 严格模式）与附带的 flags（如 `TSYNC`、`LOG` 等）。
- **规则表**：展示每条过滤指令的原始字段，并在 `COMMENT` 列翻译为直观的条件跳转（如系统调用名、架构校验、参数位掩码）与返回动作（如 `ALLOW`、`KILL`、`KILL_PROCESS`、`ERRNO(1) [EPERM]`、`TRAP(...)`）；分支汇合出现架构冲突时保留原始系统调用号而不猜测宿主机名称。
- **`Status`**：反映内核真实加载结果（`--json` 同步输出 `status`、`errno`、`failed_tid`、`listener_fd`）：
  - `loaded` / `loaded (listener fd=<fd>)`：过滤器已成功生效；默认模式下仅此类成功状态会触发“首次加载后停止”。
  - `failed (tsync conflict, tid=<tid>)`：启用 `TSYNC`（未带 `TSYNC_ESRCH`）时因线程 `<tid>` 无法同步导致安装失败，规则**未生效**且默认模式不会提前停止（JSON 中 `failed_tid` 为 `<tid>`、`errno` 为 `null`）。
  - `failed (<ERRNO>, errno=...)`：目标程序尝试安装规则但被内核以错误码拒绝，规则**未生效**。

---

## 使用注意事项

1. **隔离分析不可信样本**：`checkbox` 会真实运行目标程序（默认在首个 seccomp 规则确认生效后终止已跟踪任务，支持 `--timeout <秒>`（`>= 1`）超时控制与退出清理；如需捕获多层叠加规则可加 `--keep-running`）。分析来源不明或对抗性样本（含多线程修改内存等 TOCTOU 场景）时，仍务必在虚拟机或隔离容器中进行。
2. **仅支持 Linux（>= 5.3）**：`checkbox` 依赖 `ptrace`（`PTRACE_SEIZE` / `PTRACE_GET_SYSCALL_INFO`）。在容器或受限环境中，可能需要开启 `SYS_PTRACE` 权限或检查 `kernel.yama.ptrace_scope` 设置。
3. **文件格式与大小限制**：`checksec` 仅处理常规 Linux ELF 文件（以非阻塞方式打开并拒绝 FIFO/目录等特殊文件，单文件读取上限为 512 MiB，该上限约束单次文件读取而非整体进程内存上限），不会执行目标文件。

---

## 反馈与贡献

使用过程中遇到问题或有功能建议，欢迎提交 [Issue](https://github.com/Find-key/syscage/issues) 或 Pull Request。
