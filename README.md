<h1 align="center">syscage</h1>

<p align="center">Linux 下的 ELF 安全加固检查与 seccomp 策略分析工具</p>

<p align="center">
  <img alt="Release" src="https://img.shields.io/github/v/release/Find-key/syscage?color=3977b8">
  <img alt="CI" src="https://img.shields.io/github/actions/workflow/status/Find-key/syscage/ci.yml?branch=main&amp;label=CI">
  <img alt="Rust 1.87+" src="https://img.shields.io/badge/Rust-1.87%2B-b76541">
</p>

```sh
syscage check ./pwn              # 查看 ELF 启用了哪些保护
syscage trace ./pwn -- arg1      # 运行程序，查看它安装的 seccomp 规则
```

## 安装

**Linux x86_64** 用户可从 Releases 下载压缩包和同名的 `.sha256` 文件，在下载目录执行以下命令。

```sh
pkg=syscage-v2.0.0-linux-x86_64.tar.gz
mkdir -p ~/.local/bin
sha256sum -c "$pkg.sha256" && tar -xzf "$pkg" -C ~/.local/bin syscage
```

确保 `~/.local/bin` 在 `PATH` 中。

**从源码安装** 需要 Rust 1.87+。在仓库根目录执行 `cargo install --locked --path .` 即可。

## check · 静态检查

直接读取 ELF 文件，不执行目标程序。

```sh
syscage check ./pwn ./libc.so.6   # 同时检查程序和依赖库
syscage check -v ./pwn            # 单列显示全部架构特征
syscage check -r ./bin            # 递归扫描目录
```

```text
$ syscage check /bin/ls
  /bin/ls
  x86_64 · 64-bit · little endian · Stripped

  Hardening ────────────────────────────────────────────────────────
    ✓ RELRO     Full RELRO          ✓ Canary    Enabled
    ✓ NX        Enabled             ✓ PIE       Enabled
    ✓ FORTIFY   Enabled

  Features ─────────────────────────────────────────────────────────
    ? SHSTK     Not Declared        ? IBT       Not Declared

  Risk ─────────────────────────────────────────────────────────────
    ✓ RPATH     Disabled            ✓ RUNPATH   Disabled
    ✓ RWX       Disabled
```

| 分组 | 检查内容 |
| --- | --- |
| **Hardening** | RELRO、栈 Canary、NX、PIE 和 FORTIFY |
| **Features** | x86 的 SHSTK、IBT 或 AArch64 的 PAC、BTI |
| **Risk** | RPATH、RUNPATH 和同时可写、可执行的加载段 |

上例中的 `? Not Declared` 表示 ELF 没有声明相应的架构特征。仅凭这项检查无法确定运行时是否启用了保护。

## trace · 动态跟踪

通过 ptrace 捕获目标及其派生进程安装的 seccomp 过滤器，每层单独分析。需要 Linux 5.3+ 和相应的跟踪权限。

> **注意**　`trace` 会以当前用户权限运行目标。请在隔离环境中分析不可信样本。

默认在首次成功安装过滤器或启用严格模式后终止被跟踪的进程。加 `-k` 可继续跟踪。两种模式默认都在 10 秒后超时并终止进程。

```sh
syscage trace -q ./pwn            # 只看摘要
syscage trace -v ./pwn            # 查看安装信息和完整反汇编
syscage trace -k -t 30 ./pwn      # 观察后续安装，最多跟踪 30 秒
syscage trace -k -t 0 ./pwn       # 持续跟踪，关闭超时
```

### 读懂一条条件规则

在仓库根目录编译示例程序，下面是它在 x86_64 上的跟踪结果。

```sh
mkdir -p target
cc tests/fixtures/seccomp_summary.c -o target/summary
```

```text
$ syscage trace target/summary
  target/summary

  Seccomp policy · x86_64 ──────────────────────────────────────────
    Default: KILL_PROCESS    Analysis: Partial

  Explicit syscalls · 4 ────────────────────────────────────────────
    ALLOW (2)          read [#0], close [#3]
    CONDITIONAL (1)    write [#1]
    ERRNO (1)          getpid [#39] → EPERM

  Analysis details ─────────────────────────────────────────────────
    0006  write · args[0]_low == 0x1
          true → ALLOW    false → ERRNO [EPERM]
```

这层过滤器默认执行 `KILL_PROCESS`，对 4 个系统调用单独设了规则。

- `read` 和 `close` 直接放行。
- `getpid` 返回 `EPERM`（操作不允许）。
- `write` 要看第一个参数。指令 `0006` 检查文件描述符，只有写入标准输出（fd 1）时才放行，否则返回 `EPERM`。

因为只看系统调用号无法确定 `write` 的结果，它被归为 `CONDITIONAL`，整层分析标为 `Partial`。

## JSON 输出

两个命令都支持 `-j`。`trace -j` 会将目标的标准输出转到标准错误，方便用 `jq` 处理结果。

```sh
syscage check -j /bin/ls | jq '.hardening'
syscage trace -j target/summary | jq -c '.filters[].analysis.groups.errno[]?'
```

第二条命令筛出直接返回错误码的规则。上例中只有 `getpid` 匹配，`data` 中的 `1` 对应 `EPERM`。

```json
{"nr":39,"name":"getpid","data":1}
```

脚本可通过 syscage 的退出码判断执行结果。成功返回 `0`，运行失败或超时返回 `1`，参数错误返回 `2`。跟踪超时时仍会输出已捕获的过滤器，并设置 `timed_out: true`。
