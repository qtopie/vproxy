# Module Spec: 透明代理 Wrapper 进程 Fast-Path 与权限隔离 (Wrapper Fast-Path)

## 1. Overview
当后台 `vproxy` 守护进程已经在运行（`pidFile` 存在，`skipPrivileged == true`）时，以普通用户权限运行的透明代理包装命令（如 `vproxy agy`，`needsEbpf == true`、`needsTransparent == true`）完全依赖后台守护进程完成 eBPF/透明代理转发与上游健康管理。

若包装进程仍启动本地 `ServerManager` 并在随后无条件调用 `SetDialerControl(ebpf.GetDialerControl())`，由于普通用户进程没有 `CAP_NET_ADMIN` 权限，设置 `SO_MARK` 会持续失败（`EPERM`），导致包装进程内的 `ServerManager` 每隔 `test_interval`（如 30s）误报 `All N upstream servers are unreachable` 并打印到终端 `stderr`。

因此，当后台守护进程已存在时，透明代理包装进程应走与代理感知工具一致的 **Fast-Path**：仅执行 cgroup 迁移（含 IPC 附着与自愈）和环境变量注入后直接启动子进程，不启动本地 `ServerManager` / `ProxyHandler`，也不在无特权进程中启用 `SO_MARK` `DialerControl`。

## 2. Interface / API Contract
- **Fast-Path 判定条件** (`internal/app.go`):
  - `shouldUseTransparentWrapperFastPath(skipPrivileged, needsEbpf, needsTransparent bool) bool`
  - 当 `skipPrivileged && needsEbpf && needsTransparent` 为 `true` 时返回 `true`。
- **Fast-Path 行为**:
  1. 若 `runtime.GOOS == "linux"` 且 `a.Config.EnableEbpf != nil && *a.Config.EnableEbpf`：执行 cgroup 迁移（`cgroup.MoveProcessToVProxyCgroup(os.Getpid())` -> 失败则 `ipc.RequestAttachWithRetry` -> 仍失败则 `ipc.RequestRepair` 后重试）。
  2. **禁止**调用 `a.setupServices()`、`sm.Start()`、`ph.StartTransparent()`、`ebpf.Load()`。
  3. **禁止**在无特权 wrapper 中调用 `ebpf.SetEnabled(true)` 和 `SetDialerControl(ebpf.GetDialerControl())`。
  4. 按现有规则注入 `SSL_CERT_FILE`/`NODE_EXTRA_CA_CERTS`（仅 `IsVerbose()` 时）及带 wrapper 凭证的 `http_proxy`/`https_proxy`/`all_proxy`（`http://vproxy-wrapper:1@127.0.0.1:<port>`）、`VPROXY_WRAPPER=1`、`NO_PROXY` 后执行子命令。
- **eBPF 透明代理 `FINAL,DIRECT` 覆盖**:
  - 在 Linux eBPF cgroup 模式（`serveTransparent` 且 `ph.ebpfResult != nil`）下，所有被拦截连接均来自 `vproxy <cmd>` 包装进程，因此调用 `forwardWithOptions(conn, target, true)` 将未命中显式规则而落入 `FINAL,DIRECT` 的连接覆盖为 `PROXY`；显式 `DIRECT` / `BLOCK` / `INTERCEPT` 规则以及 TUN / 非 eBPF 全局透明代理行为保持不变。
- **非 Fast-Path 权限守卫**:
  - 仅在 `!skipPrivileged` 时调用 `ebpf.SetEnabled(true)` 与 `SetDialerControl(ebpf.GetDialerControl())`。

## 3. Acceptance Criteria (BDD)

### Feature: 后台守护进程存在时透明代理 Wrapper 不启动本地 ServerManager 且不触发 SO_MARK 误报

#### Scenario 1: [SPEC-WRAPPER-001] 后台守护进程运行时 `vproxy agy` 命中 Fast-Path
- **Given** 后台守护进程 PID 文件存在（`skipPrivileged == true`），且命令为透明代理包装模式（`needsEbpf == true`, `needsTransparent == true`）
- **When** 调用 `shouldUseTransparentWrapperFastPath(true, true, true)`
- **Then** 返回 `true`；当 `skipPrivileged == false` 或 `needsEbpf == false` 或 `needsTransparent == false` 时返回 `false`。
- **Mapped Test:** `internal/app_wrapper_test.go:TestShouldUseTransparentWrapperFastPath`

#### Scenario 2: [SPEC-WRAPPER-002] Fast-Path 不会触发上游探测也不会覆盖 DialerControl
- **Given** 配置了不可达的本地上游端口或统计探测次数的本地测试服务器，且存在模拟后台守护进程的 PID 文件
- **When** `RunWrapper` 执行透明代理模式子命令（如模拟 `agy` 退出 0）
- **Then** 测试上游服务器收到 **0** 次健康探测请求，全局 `GetDialerControl()` 保持为 `nil`（未设置 `SO_MARK`），且不输出 `All .* upstream servers are unreachable`。
- **Mapped Test:** `internal/app_wrapper_test.go:TestRunWrapper_TransparentFastPathSkipsServerManagerAndDialerControl`

#### Scenario 3: [SPEC-WRAPPER-003] 透明 Wrapper 环境变量注入携带 Wrapper 认证标记
- **Given** `App` 配置了 `LocalHTTP > 0`
- **When** 调用 `buildTransparentWrapperEnv()`
- **Then** 注入的 `http_proxy`/`https_proxy`/`HTTP_PROXY`/`HTTPS_PROXY` 均包含 `vproxy-wrapper:1@` 凭证且设置 `VPROXY_WRAPPER=1`。
- **Mapped Test:** `internal/app_wrapper_test.go:TestBuildTransparentWrapperEnv_IncludesWrapperMarker`

#### Scenario 4: [SPEC-WRAPPER-004] eBPF 透明代理对 Wrapper 流量将 `FINAL,DIRECT` 覆盖为 `PROXY`
- **Given** 路由规则仅包含内网 `DIRECT` 规则与 `FINAL,DIRECT`
- **When** `resolveForwardAction` 以 eBPF wrapper 模式（`forceProxyOnFinal = true`）匹配外部域名（如 `github.com`）与内网地址（如 `192.168.1.1`）
- **Then** 外部域名返回 `PROXY`，而显式 `DIRECT` 规则命中的内网地址仍返回 `DIRECT`。
- **Mapped Test:** `internal/handler_wrapper_test.go:TestResolveForwardAction_WrapperOverridesFinalDirect`
