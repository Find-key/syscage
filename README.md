# syscage

轻量级 Linux 二进制安全分析与 seccomp 沙箱透视工具。

拿到一个 Linux 可执行文件或 CTF 附件时，用两条命令即可快速看清它的**安全加固状态**和**运行期 seccomp 沙箱规则**：

- **`syscage checksec`** — 一眼体检单个或多个 ELF 文件（支持 `-r` 目录递归扫描）的 14 项安全属性，用颜色直观标出安全项与风险项，支持 `--json` 输出。
- **`syscage checkbox`** — 运行目标程序，自动捕获它（以及其子进程、子线程）加载的 seccomp 规则与严格模式，带语义高亮反汇编为人类可读的条件与动作，并标明规则是否真正生效；支持 `--timeout` 超时保护、`--json` 与 `--keep-running`。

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

需要已安装 Rust 工具链（`cargo`）：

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
SHSTK:         Enabled
IBT:           Enabled
PAC:           Unknown
BTI:           Unknown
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

- **绿色**：安全状态（如开启了 `Full RELRO` / `NX` / `PIE` / `Canary`，或未发现 `RPATH` / `RUNPATH` / `RWX` 风险）
- **红色**：存在安全风险（如缺失关键保护，或检测到 `RPATH` / `RUNPATH` / `RWX` 可读写执行段）
- **黄色**：部分防护或未知状态（如 `Partial RELRO`，或在非 x86 架构上的 `SHSTK` / `IBT`）
- **无色**：纯信息项（`Arch`、`Stripped`）

#### 检查项说明

| 项目 | 说明 |
| :--- | :--- |
| `Arch` | 目标架构、位宽与字节序（如 `amd64-64-little`） |
| `RELRO` | 重定位表只读保护（`Full RELRO` / `Partial RELRO` / `No RELRO`） |
| `SHSTK` / `IBT` | Intel CET 硬件级控制流保护（影子栈与间接分支追踪，仅 x86/x86_64 适用） |
| `PAC` / `BTI` | ARMv8.3+ 指针认证与分支目标识别保护（仅 AArch64 适用） |
| `Canary` | 栈溢出金丝雀保护（静态无符号二进制显示 `Unknown`） |
| `NX` | 栈不可执行保护（防止栈上直接执行 Shellcode） |
| `PIE` | 地址空间随机化支持；普通共享库显示 `DSO`，未开启时显示固定加载基址（如 `Disabled (base 0x400000)`） |
| `FORTIFY` | 常见内存/字符串操作函数的编译期边界加固 |
| `RPATH` / `RUNPATH` | 硬编码动态库搜索路径（开启时可能存在库劫持风险） |
| `Stripped` | 是否剥离符号表（用于辅助判断逆向难度） |
| `RWX` | 是否存在同时可读、可写、可执行的内存段（开启时存在注入执行风险） |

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
- **规则表**：展示每条过滤指令的原始字段，并在 `COMMENT` 列翻译为直观的条件跳转（如系统调用名、架构校验、参数位掩码）与返回动作（如 `ALLOW`、`KILL`、`KILL_PROCESS`、`ERRNO(1) [EPERM]`、`TRAP(...)`）。
- **`Status`**：反映内核真实加载结果：
  - `loaded`：过滤器已成功生效（若启用了通知监听器，还会显示 `listener fd`）。
  - `failed (<ERRNO>, errno=...)`：目标程序尝试安装规则但被内核拒绝，规则实际**未生效**。

---

## 使用注意事项

1. **隔离分析不可信样本**：`checkbox` 会真实运行目标程序（默认在首个 seccomp 规则生效后立即终止目标进程，降低后续负载执行风险；如需捕获多层叠加规则可加 `--keep-running`）。分析来源不明的二进制文件或恶意样本时，仍建议在虚拟机或隔离容器中进行。
2. **仅支持 Linux**：`checkbox` 依赖 Linux 调试跟踪机制（`ptrace`）。在部分容器或受限环境中，可能需要开启 `SYS_PTRACE` 权限或检查系统 `kernel.yama.ptrace_scope` 设置。
3. **文件格式要求**：`checksec` 仅支持标准 Linux ELF 文件（可执行文件、动态库等），传入脚本或其他格式文件会直接提示错误且不会执行文件。

---

## 反馈与贡献

使用过程中遇到问题或有功能建议，欢迎提交 [Issue](https://github.com/Find-key/syscage/issues) 或 Pull Request。
