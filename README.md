# syscage

用两条命令检查 Linux 二进制文件的安全加固和 seccomp 策略。

```sh
syscage check ./app                # 静态检查 ELF，不执行程序
syscage trace ./app -- arg1 arg2   # 运行程序，捕获它安装的 seccomp 规则
```

**`trace` 会以当前用户权限运行目标程序。** 请在隔离环境中分析不可信样本。跟踪默认在首次成功安装过滤器或严格模式后停止，超时时限为 10 秒。

从 1.x 升级时，请将 `checksec` 改为 `check`，将 `checkbox` 改为 `trace`。旧命令名已移除，JSON 字段也有变化。详见[迁移说明](CHANGELOG.md)。

## 安装

### Linux x86_64 预编译包

从 [GitHub Releases](https://github.com/Find-key/syscage/releases) 下载对应版本的压缩包和同名 `.sha256` 文件，在下载目录执行以下命令。这里以 v2.0.0 为例。

```sh
archive=syscage-v2.0.0-linux-x86_64.tar.gz
sha256sum -c "$archive.sha256" &&
  tar -xzf "$archive" syscage &&
  install -Dm755 syscage "$HOME/.local/bin/syscage" &&
  "$HOME/.local/bin/syscage" --version
```

确保 `~/.local/bin` 在 `PATH` 中。升级时换用新版本的文件并重复以上步骤。卸载时删除 `~/.local/bin/syscage`。

### 从源码安装

需要 Linux、Rust 1.87 或更高版本和 Cargo。项目使用 Rust Edition 2024。

```sh
git clone https://github.com/Find-key/syscage.git
cd syscage
cargo install --locked --path .
syscage --version
```

更新源码后重新执行安装命令即可升级。卸载使用 `cargo uninstall syscage`。

## check · 静态检查

```sh
syscage check ./app ./libc.so.6
syscage check -v ./app       # 单列显示全部字段
syscage check -rj ./bin      # 递归扫描目录，输出 JSON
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

默认只显示目标架构适用的特征。终端宽度不足时自动切换到单列。`✓` 表示检测到保护或未发现对应风险，`✗` 表示缺少保护或发现风险，`?` 表示部分保护、未声明或无法判断。

| 检查项 | 如何解读 |
|---|---|
| Arch、Stripped | 架构、位宽、字节序及静态符号表状态 |
| RELRO、PIE | 重定位只读保护及位置无关执行支持。普通共享库标为 `DSO` |
| Canary、FORTIFY | 根据符号和重定位判断。缺少可用符号时可能显示 `Unknown` |
| NX、RWX | NX 优先检查 `PT_GNU_STACK`，缺失时根据架构推断。RWX 只检查同时可写、可执行的 `PT_LOAD` 段 |
| RPATH、RUNPATH | 是否声明动态库搜索路径 |
| SHSTK、IBT、PAC、BTI | x86 CET 和 AArch64 的 GNU 属性声明。静态标记无法证明运行时已启用保护 |

架构特征有五种状态。`Marked` 和 `Cleared` 表示相应位为 1 和 0，`Not Declared` 表示没有声明，`N/A` 表示架构不适用，`Invalid` 表示记录损坏或扫描超出预算。单文件上限为 512 MiB，每个 ELF 最多扫描 100 万条 Note 和属性记录。

## trace · 动态跟踪

```sh
syscage trace -q ./app           # 精简摘要
syscage trace -v ./app           # 安装信息和完整反汇编
syscage trace -k -t 30 ./app     # 继续观察后续安装，最多跟踪 30 秒
syscage trace -k -t 0 ./app      # 持续跟踪，关闭超时
```

在仓库根目录运行 `mkdir -p target && cc tests/fixtures/seccomp_summary.c -o target/summary` 可复现下面的样本。系统调用编号随架构变化。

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

- `Default` 是未单独列出的系统调用所走的默认路径。括号内的数量统计显式匹配的不同调用号，共享同一返回动作也分别计数。
- `getpid [#39] → EPERM` 表示该调用会收到权限错误。`write` 的结果取决于第一个参数，因此列为 `CONDITIONAL`。
- `Complete` 表示本层策略可完整分类，`Partial` 表示仍有未判定的路径，`Unsupported` 表示无法提取可用分类或默认动作。

跟踪依赖 Linux 5.3+ 的 ptrace 接口及相应权限。报告覆盖目标及其派生任务，按安装时观测到的架构逐层分析。多层策略没有合并。多线程目标可能在读取与内核安装之间修改过滤器。

## JSON 与脚本

```sh
syscage check -j /bin/ls | jq '.hardening'
syscage trace -j target/summary | jq -c '.filters[].analysis.groups.errno[]?'
```

`-j` 总是输出完整字段。文本视图和配色选项不改变 JSON。`trace -j` 将目标标准输出转到标准错误，便于管道处理。

- **check** 单文件返回对象，多文件或 `-r` 返回数组。字段为 `file`、`arch`、`hardening`、`features`、`risk`、`stripped`。未知布尔值为 `null`，枚举使用小写下划线，`hardening.pie_base` 为十六进制字符串或 `null`。
- **trace** 根字段为 `binary`、`args`、`pid`、`stopped_after_filter`、`timed_out`、`filters`。每次安装分别记录状态和规则。安装失败或严格模式下 `analysis` 为 `null`。安装事件的 `errno` 描述安装错误，`analysis.groups.errno[].data` 是规则指定的错误码。

退出码 `0` 表示 syscage 执行成功，`1` 表示运行失败或超时，`2` 表示参数错误。目标程序自身的退出状态单独报告。批量检查部分失败时仍输出成功项。跟踪中超时会保留已捕获的 JSON 并设置 `timed_out`。脚本应同时检查退出码和输出。

## 本地验证

```sh
SYSCAGE_REQUIRE_PTRACE=1 cargo test --locked
cargo build --locked --release
python3 scripts/bench_trace.py
python3 scripts/test_trace_faults.py
```

测试样本使用 `cc` 编译。基准脚本比较直接运行、默认跟踪和关闭超时的耗时。可选故障测试需要支持注入的 `strace` 及使用 `clone3` 的 glibc 环境。
