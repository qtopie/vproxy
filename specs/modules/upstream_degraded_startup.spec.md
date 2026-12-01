# Module Spec: 上游全不可用时的降级启动与自动恢复 (Upstream Degraded Startup)

## 1. Overview
当 `vproxy` 配置了上游代理（`len(upstreams) > 0`）但在启动时所有上游均不可达（`sm.GetBestServer() == ""`）时，避免强行接管全局 TUN / 透明代理路由导致用户断网。系统应进入**降级模式（Degraded Mode）**：保持控制面（Web UI / API、配置热重载、后台健康探测）可用，暂不激活透明代理数据面与全局路由；待后台探测到任一上游恢复可用后，自动激活透明代理并退出降级模式。

## 2. Interface / API Contract
- **State Machine (`App` / `ServerManager`)**:
  - `hasConfiguredUpstreams := len(a.Config.Upstreams) > 0`
  - 若 `hasConfiguredUpstreams && sm.GetBestServer() == ""`:
    - `App` 进入降级状态（`degraded = true`，`transparentActive = false`）。
    - 不调用 `ph.StartTransparent()` 与 `a.SelfHeal()`（不创建 Wintun / 不注入 `0.0.0.0/1` 路由 / 不启用全局透明劫持）。
    - 正常启动 Web UI / API、IPC 服务、配置热监听与 `ServerManager` 周期探测。
  - 若 `len(a.Config.Upstreams) == 0`（纯直连 / 本地重写模式）或 `sm.GetBestServer() != ""`:
    - 按原有流程正常启动透明代理与 `SelfHeal()`。
- **Auto-Recovery Hook**:
  - 当处于降级状态且 `ServerManager` 后续探测到可用上游（`GetBestServer() != ""`）时，触发一次透明代理激活（`StartTransparent()` + `SelfHeal()`），并将 `degraded` 置为 `false`、`transparentActive` 置为 `true`。
- **HTTP Status / Frontend Contract**:
  - `GET /api/status`（或现有状态接口）返回：
    - `degraded` (`bool`)
    - `transparent_active` (`bool`)
    - `active_upstream` (`string`)
  - 前端顶栏在 `degraded === true` 时显示 `Degraded (No Upstream)` 提示徽章，引导用户在控制台检查或修改 `upstreams` 配置。

## 3. Acceptance Criteria (BDD)

### Feature: 上游不可用降级启动与自动恢复

#### Scenario 1: [SPEC-DEGRADE-001] 所有上游不可达时降级启动，不接管全局路由
- **Given** 配置了至少一个 `upstreams`（如 `socks5://127.0.0.1:59999`），且全部不可达
- **When** `vproxy` 启动执行初始化决策
- **Then** `sm.GetBestServer()` 为空，系统进入降级模式：Web API 正常监听可用，但**不**调用 `StartTransparent()` 与 `SelfHeal()`，系统原有网络路由保持不变。
- **Mapped Test:** `internal/app_degraded_test.go:TestDegradedStartup_NoHealthyUpstreamSkipsTransparent`

#### Scenario 2: [SPEC-DEGRADE-002] 无上游配置（纯直连模式）不触发降级
- **Given** `upstreams` 为空列表 `[]`
- **When** `vproxy` 启动执行初始化决策
- **Then** 系统不进入降级模式，正常启动透明代理与本地规则转发。
- **Mapped Test:** `internal/app_degraded_test.go:TestDegradedStartup_EmptyUpstreamsStartsNormally`

#### Scenario 3: [SPEC-DEGRADE-003] 上游恢复后自动激活透明代理
- **Given** `vproxy` 当前处于降级模式（`degraded == true`, `transparentActive == false`）
- **When** 某一个配置的上游代理恢复可用并被 `ServerManager` 探测通过
- **Then** 自动触发 `StartTransparent()` 与 `SelfHeal()`，`degraded` 变为 `false`，`transparentActive` 变为 `true`。
- **Mapped Test:** `internal/app_degraded_test.go:TestDegradedStartup_AutoRecoversWhenUpstreamHealthy`

#### Scenario 4: [SPEC-DEGRADE-004] 降级状态通过 Web API 暴露给前端展示
- **Given** `vproxy` 处于降级模式
- **When** 前端请求 `GET /api/status`
- **Then** 返回 HTTP 200 JSON，包含 `degraded: true`、`transparent_active: false`、`active_upstream: ""`。
- **Mapped Test:** `internal/web_test.go:TestWebStatus_ReportsDegradedState`
