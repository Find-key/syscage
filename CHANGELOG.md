# 版本变更

## v2.0.0

本版调整了命令、JSON 结构和默认跟踪时限。升级前请更新调用脚本。

### 从 1.x 迁移

| 旧用法 | 2.0 用法 |
|---|---|
| `syscage checksec ./app` | `syscage check ./app` |
| `syscage checkbox ./app` | `syscage trace ./app` |
| `checkbox --stop-after-filter` | `trace` 默认在首次成功安装后停止 |
| `checkbox --no-stop-after-filter` | `trace -k` 或 `trace --keep-running` |
| 持续跟踪且不限时 | `trace -k -t 0` |

旧命令名已移除。默认时限为 10 秒，`-k` 仅改变首次安装后的行为。向目标传参请使用 `syscage trace ./app -- arg1 arg2`。

### 脚本与输出

- `check -j` 对单文件输出对象，多文件及递归扫描输出数组。按 `arch`、`hardening`、`features` 和 `risk` 分组，无法判断的布尔项为 `null`。
- `trace -j` 将根字段 `root_pid`、`events` 改为 `pid`、`filters`。每次安装分别记录，已加载过滤器的 `analysis` 包含默认动作、系统调用分组和未解析指令。
- 跟踪中超时会保留已捕获的 JSON 记录并设置 `timed_out`。目标的标准输出在 JSON 模式下转到标准错误。
- 窄终端中的 ELF 摘要、策略条件和未解析指令编号会自动换行。
- `trace -q` 显示精简摘要，`trace -v` 附完整反汇编。`check -v` 显示所有特征。文本详细程度不改变 JSON 字段。
- 成功、执行失败及用法错误分别返回 0、1、2。批量扫描部分失败或跟踪超时时，请同时检查退出码和输出。

### 可靠性与构建

- 递归扫描报告不可读文件。GNU 属性解析限制累计记录数，并区分不同对齐方式。
- 跳过的指令不再影响后续反汇编。跟踪器遇到系统调用信息读取错误、计时线程启动失败或输出写入失败时，停止并清理目标。
- 使用 Rust Edition 2024，源码构建最低要求为 Rust 1.87。Release 默认移除符号表。
