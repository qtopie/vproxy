# Module Spec: Unified CLI Subcommands & Flags (`cobra`)

## 1. Overview
统一 `vproxy` CLI 的子命令（Subcommand）与参数标志（Flag）体系，基于 `github.com/spf13/cobra`（方案 B）重构命令行解析，解决当前标准库 `flag.Parse()` 导致的以下问题：
- Flag 必须写在子命令之前（`vproxy start -v` 无效，仅 `vproxy -v start` 有效）。
- `connect` 子命令独自使用 `flag.NewFlagSet` 解析 `--http`，与全局 `-http` 形成两套解析逻辑。
- 各内置子命令缺少独立的 `--help` 提示与一致的 POSIX `--long` / `-s` 短参规范。

同时，必须严格保留 `vproxy` 的核心 **Wrapper 透明代理模式**（如 `vproxy curl -v https://example.com`），确保外部命令自身的参数不会被 `vproxy` 误拦截。

## 2. Interface / API Contract

### 2.1 Command Tree
Root command: `vproxy [global-flags] <subcommand | -- | cmd> [args...]`

Built-in subcommands:
- `start` — 前台运行 `vproxy` 服务端（含 Web UI）
- `init` — 执行特权初始化并启动后台守护进程
- `stop` — 停止后台守护进程
- `clean` — 清理路由/环境并停止守护进程（需要提权）
- `status` — 显示后台守护进程与配置状态
- `connect <host> <port>` — 通过 HTTP `CONNECT` 桥接 stdin/stdout（用于 SSH `ProxyCommand`）
- `version` — 显示版本、Git Commit、Go 运行时与平台信息
- `completion` — Cobra 原生 Shell 自动补全脚本生成

Fallback Wrapper mode:
- `<cmd> [args...]` — 当第一个非 Flag 参数不是内置子命令时，作为外部命令通过 `App.RunWrapper` 执行
- `-- <cmd> [args...]` — 显式终止 `vproxy` 参数解析，强制将后续所有参数作为外部命令透传（支持包装与内置子命令同名的外部程序）

### 2.2 Unified Flags
所有 Flag 均通过 Cobra/pflag 定义，同时支持置于子命令之前（Persistent）与置于内置子命令之后：

| Flag | Short | Type | Default | Scope | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `--config` | `-c` | `string` | `"vproxy.json"` | Global (Persistent) | 配置文件路径 |
| `--verbose` | `-v` | `bool` | `false` | Global (Persistent) | 启用详细调试日志 |
| `--http` | — | `string` | `"8118"` | Global (Persistent) | 本地 HTTP 代理端口（`start`/`init`/wrapper）；`connect` 子命令下同时支持 `port`、`host:port` 或 `http://user:pass@host:port` |
| `--socks` | — | `int` | `0` | Global (Persistent) | 本地 SOCKS5 代理端口（`0` 表示禁用） |
| `--trans` | — | `int` | `10080` | Global (Persistent) | 本地透明代理端口 |
| `--tun` | — | `bool` | `false` | Global (Persistent) | 启用 TUN 模式（仅 Linux） |
| `--version` | `-V` | `bool` | `false` | Root | 显示版本信息并退出（与 `vproxy version` 等价） |
| `--help` | `-h` | `bool` | `false` | Root & All Subcommands | 显示帮助信息 |

### 2.3 Legacy Single-Dash Compatibility
为避免破坏既有脚本、systemd unit 与后台拉起参数，在进入 Cobra 解析之前（且仅限 wrapper 命令名之前），对历史单短横线多字母参数执行向后兼容归一化：
- `-config` → `--config`
- `-http` → `--http`
- `-socks` → `--socks`
- `-trans` → `--trans`
- `-tun` → `--tun`
- `-version` → `--version`

### 2.4 `--http` Resolution Contract
- **Server / Wrapper 模式**（`start`、`init`、wrapper）：将 `--http` 解析为整数端口（`0`–`65535`）；若格式非合法整数端口，返回明确错误并退出（exit code 1）。
- **`connect` 模式**：解析优先级为 `CLI --http (when changed)` → `VPROXY_HTTP_ADDR` 环境变量 → 默认 `127.0.0.1:8118`；纯数字端口自动补全为 `127.0.0.1:<port>`。

### 2.5 Wrapper Mode Flag Isolation
- Root 命令在扫描到第一个非内置子命令的参数（或 `--`）时，立即停止 `vproxy` 自身的 Flag 解析。
- 该位置之后的任何 `-v`、`--http`、`-c` 等参数**一律原样透传**给外部命令（如 `vproxy curl -v https://example.com` 中 `-v` 归 `curl` 所有；`vproxy -v curl https://example.com` 中 `-v` 归 `vproxy` 所有）。

## 3. Acceptance Criteria (BDD)

### Feature: Subcommand 与 Flag 统一解析

#### Scenario 1: [SPEC-CLI-001] Flag 置于子命令前后等价
- **Given** 用户执行 `vproxy -v --config /etc/vproxy/config.json start --socks 1080` 或 `vproxy start -v --config /etc/vproxy/config.json --socks 1080`
- **When** Cobra 解析命令行参数
- **Then** 两种写法均成功解析出相同的 `configPath="/etc/vproxy/config.json"`、`verbose=true`、`localSocks=1080`，并分发至 `start` 子命令
- **Mapped Test:** `cmd/vproxy/cli_test.go:TestCLI_FlagPlacementEquivalence`

#### Scenario 2: [SPEC-CLI-002] 兼容历史单短横线多字母 Flag
- **Given** 调用方传入历史参数形式（如 `vproxy -c custom.json -tun -http 8888 -socks 1080 init` 或 `vproxy -version`）
- **When** CLI 入口执行参数归一化并交由 Cobra 解析
- **Then** 所有单短横线多字母参数正确映射为对应 `--long` flag，不触发 pflag 短参簇错误
- **Mapped Test:** `cmd/vproxy/cli_test.go:TestCLI_LegacySingleDashNormalization`

#### Scenario 3: [SPEC-CLI-003] `connect` 子命令统一使用 `--http`
- **Given** 用户执行 `vproxy connect --http 8888 github.com 22` 或 `vproxy --http 127.0.0.1:8888 connect github.com 22`
- **When** `connect` 子命令解析目标地址与代理地址
- **Then** 两者均解析出 `host="github.com"`、`port="22"`、`proxyAddr="127.0.0.1:8888"`；当未传 `--http` 且设置 `VPROXY_HTTP_ADDR=127.0.0.1:9000` 时使用环境变量
- **Mapped Test:** `cmd/vproxy/connect_test.go:TestParseConnectArgs`

#### Scenario 4: [SPEC-CLI-004] Wrapper 模式参数隔离与 `--` 透传
- **Given** 用户执行 `vproxy -v curl -v -c cookie.txt https://example.com` 或 `vproxy -v -- status -f`
- **When** CLI 分发器识别到非内置子命令 `curl` 或显式分隔符 `--`
- **Then** 仅前置 `-v` 作用于 `vproxy`；`curl` 收到完整参数 `["curl", "-v", "-c", "cookie.txt", "https://example.com"]`，`--` 场景下 `status` 收到 `["status", "-f"]` 而不会触发内置 `status` 子命令
- **Mapped Test:** `cmd/vproxy/cli_test.go:TestCLI_WrapperIsolationAndDoubleDash`

#### Scenario 5: [SPEC-CLI-005] 无效子命令 Flag 与非法 `--http` 端口报错
- **Given** 用户执行 `vproxy start --unknown-flag` 或 `vproxy start --http notaport`
- **When** Cobra 解析并校验参数
- **Then** 返回非零退出码并在 stderr 输出清晰错误信息，不静默忽略
- **Mapped Test:** `cmd/vproxy/cli_test.go:TestCLI_InvalidFlagsError`
