# Module Spec: Cross-Platform Git (HTTPS + SSH) & `vproxy connect`

## 1. Overview
为 `vproxy` 提供跨平台（Linux / macOS / Windows）统一的 Git HTTPS 与 Git SSH 代理支持：
1. 内置 `vproxy connect <host> <port>` 子命令：纯 Go 标准库实现的 HTTP `CONNECT` stdio 隧道，替代各平台不兼容的外部 `nc`。
2. 优化 `App.RunWrapper`：统一命令名归一化（兼容 `.exe`）、同步配置端口、去重注入代理环境变量及默认 `GIT_SSH_COMMAND`。

## 2. Interface / API Contract
- **CLI Subcommand (`cmd/vproxy`):**
  - `vproxy connect [--http <port|addr>] <host> <port>`
  - 代理地址优先级：`--http`（子命令或全局非默认） > `VPROXY_HTTP_ADDR` 环境变量 > 默认 `127.0.0.1:8118`。
  - 支持 `host:port` 及 `http://[user:pass@]host:port` 格式。
  - **Stdout 契约：** 除隧道转发字节流外，严禁向 `os.Stdout` 写入任何日志；错误仅输出至 `os.Stderr` 并以非 0 退出码退出。
- **Wrapper Env Builder (`internal`):**
  - `BuildGitEnv(baseEnv []string, httpProxy, socksProxy, vproxyExe string) []string`
  - 归一化命令名：`strings.TrimSuffix(strings.ToLower(filepath.Base(cmdName)), ".exe")`。
  - 仅在 `baseEnv` 中未设置 `GIT_SSH_COMMAND` 时注入 `ssh -o ProxyCommand='"<slash_path>" connect %h %p'`。

## 3. Acceptance Criteria (BDD)

### Feature: `vproxy connect` HTTP CONNECT Tunnel

#### Scenario 1: [SPEC-GIT-001] CONNECT 握手、预读字节透传与半关闭排空
- **Given** 本地 HTTP 代理在 `CONNECT` 返回 `200 Connection Established` 后紧随发送 SSH banner 字节
- **When** 运行 `runConnect` 连接代理并转发 `stdin` -> `conn` -> `stdout`
- **Then** 预读缓冲中的 banner 字节不得丢失，且 `stdin` EOF 触发 `CloseWrite()` 后仍能完整接收服务端剩余输出并正常退出（退出码 0）
- **Mapped Test:** `cmd/vproxy/connect_test.go:TestRunConnect_SuccessAndBufferedBanner`

#### Scenario 2: [SPEC-GIT-002] CONNECT 失败状态码处理
- **Given** 本地 HTTP 代理返回 `403 Forbidden` 或 `502 Bad Gateway`
- **When** 运行 `runConnect`
- **Then** 返回非 nil 错误（不向 `stdout` 写入 HTTP 错误响应体）
- **Mapped Test:** `cmd/vproxy/connect_test.go:TestRunConnect_Non200Status`

#### Scenario 3: [SPEC-GIT-003] IPv6 目标地址与 `VPROXY_HTTP_ADDR` 解析
- **Given** 目标 host 为 IPv6（如 `::1`）且设置了 `VPROXY_HTTP_ADDR`
- **When** 构造 `CONNECT` 请求
- **Then** 请求行与 `Host` 头均使用 `net.JoinHostPort` 格式 `[::1]:22`
- **Mapped Test:** `cmd/vproxy/connect_test.go:TestRunConnect_IPv6Target`

### Feature: `RunWrapper` Git 环境注入与跨平台路径安全

#### Scenario 4: [SPEC-GIT-004] Windows 含空格路径与 Git Bash 兼容
- **Given** `vproxyExe` 为 `C:\Program Files\vproxy\vproxy.exe`，且环境未设置 `GIT_SSH_COMMAND`
- **When** 调用 `BuildGitEnv`
- **Then** 注入的 `GIT_SSH_COMMAND` 使用正斜杠且双引号包裹可执行路径：`ssh -o ProxyCommand='"C:/Program Files/vproxy/vproxy.exe" connect %h %p'`，并包含 `VPROXY_HTTP_ADDR`、`http_proxy`、`https_proxy`
- **Mapped Test:** `internal/app_git_test.go:TestBuildGitEnv_WindowsPathAndVars`

#### Scenario 5: [SPEC-GIT-005] 不覆盖用户自定义 `GIT_SSH_COMMAND` 且不注入空 `ALL_PROXY`
- **Given** `baseEnv` 已包含 `GIT_SSH_COMMAND=ssh -i ~/.ssh/custom`，且 `socksProxy` 为空
- **When** 调用 `BuildGitEnv`
- **Then** 保留用户原有的 `GIT_SSH_COMMAND`，且不注入 `all_proxy` / `ALL_PROXY`
- **Mapped Test:** `internal/app_git_test.go:TestBuildGitEnv_PreservesExistingGitSSHAndSkipsEmptySocks`

#### Scenario 6: [SPEC-GIT-006] 命令名归一化（`.exe` 兼容）
- **Given** 输入命令为 `C:\Program Files\Git\cmd\git.exe` 或 `curl.exe`
- **When** 调用 `normalizeCommandName`
- **Then** 分别返回 `"git"` 与 `"curl"`
- **Mapped Test:** `internal/app_git_test.go:TestNormalizeCommandName`

### Feature: `vproxy <cmd>` Wrapper 默认代理（覆盖 `FINAL,DIRECT`）

#### Scenario 7: [SPEC-GIT-007] Wrapper 标识透传（`VPROXY_WRAPPER=1` / `X-Vproxy-Wrapper`）
- **Given** `VPROXY_WRAPPER=1` 且通过 `runConnect` 发起 `CONNECT` 请求
- **When** 构造并发送 `CONNECT` 请求头
- **Then** 请求头包含 `X-Vproxy-Wrapper: 1`
- **Mapped Test:** `cmd/vproxy/connect_test.go:TestRunConnect_WrapperHeader`

#### Scenario 8: [SPEC-GIT-008] Wrapper 流量仅覆盖 `FINAL,DIRECT` 而保留显式规则
- **Given** 路由规则配置为 `["DOMAIN,internal.local,DIRECT", "DOMAIN,blocked.local,BLOCK", "FINAL,DIRECT"]`
- **When** 对命中 `FINAL,DIRECT` 的目标（如 `github.com`）与显式规则目标分别调用 `resolveForwardAction(..., forceProxyOnFinal=true)`
- **Then** `github.com` 动作被覆盖为 `ActionProxy`；`internal.local` 仍为 `ActionDirect`；`blocked.local` 仍为 `ActionBlock`
- **Mapped Test:** `internal/handler_wrapper_test.go:TestResolveForwardAction_WrapperOverridesFinalDirect`

#### Scenario 9: [SPEC-GIT-009] `vproxy ssh` 自动注入 `ProxyCommand`
- **Given** 用户执行 `vproxy ssh cloudcone`（未显式传入 `ProxyCommand` 或 `-J`）
- **When** 调用 `BuildSSHArgs`
- **Then** 自动前置 `-o` 与 `ProxyCommand="<slash_path>" connect %h %p` 并注入 `VPROXY_WRAPPER=1`；若用户已传入 `-J` 或 `ProxyCommand`，则保持原参数不变
- **Mapped Test:** `internal/app_git_test.go:TestBuildSSHArgs`
