# Module Spec: Wails v3 桌面客户端 (vproxy-gui)

## 1. Overview
本模块定义基于 **Wails v3 (`github.com/wailsapp/wails/v3`)** 的 `vproxy` 跨平台桌面 GUI 客户端（`vproxy-gui`），在**完全不破坏现有 `cmd/vproxy` CLI/Daemon 功能与纯 Go 编译链路**的前提下，为 `vproxy` 提供原生桌面窗口、系统托盘（System Tray）与后台守护进程状态监控能力。

### 核心设计原则
1. **零侵入与职责隔离**：
   - `cmd/vproxy` 与根目录 `go.mod` 保持 100% 纯净，不引入任何 Wails/WebKit/GTK CGO 依赖，现有 CLI（`init`、`clean`、`run`、`agy`、`version` 等）及交叉编译流水线不受任何影响。
   - `vproxy-gui` 位于独立的 Go 子模块 `cmd/vproxy-gui/`（通过 `replace github.com/qtopie/vproxy => ../..` 复用 `frontend.DistFS`）。
2. **控制面与数据面分离（非特权 GUI + 特权 Daemon）**：
   - `vproxy-gui` 以普通桌面用户权限运行，不直接接管 TUN/eBPF/Wintun。
   - 通过 HTTP API（默认 `http://127.0.0.1:38899`，支持自定义地址）与后台运行的 `vproxy` 守护进程通信，读取抓包 Traces 与读写配置。
3. **100% 复用现有 Fluent UI 前端**：
   - 直接嵌入并加载已有的 `frontend/dist`（React 18 + Fluent UI v9 + Monaco Editor）。
   - Wails WebView 内置 HTTP AssetHandler 中间件将 `/api/*` 请求透明转发至目标 `vproxy` Daemon Web API，使现有前端代码无需大幅改造即可在桌面端无缝运行。

---

## 2. Architecture & Interface Contract

### 目录与模块结构
```text
cmd/vproxy-gui/
├── go.mod              # 独立 Wails v3 模块，不污染根 go.mod
├── main.go             # Wails v3 Application 初始化、窗口、托盘与 AssetHandler
├── service.go          # VProxyService (健康检查、API 地址配置、状态查询)
├── service_test.go     # 单元测试（Mock HTTP Server）
└── assets/             # 托盘图标等静态资源
```

### `VProxyService` Go 契约
```go
type DaemonStatus struct {
	Connected    bool   `json:"connected"`
	ManagedByGUI bool   `json:"managed_by_gui"`
	ApiURL       string `json:"api_url"`
	LastError    string `json:"last_error,omitempty"`
	CheckedAt    string `json:"checked_at"`
}

type VProxyService struct { ... }
func (s *VProxyService) GetStatus() DaemonStatus
func (s *VProxyService) SetApiURL(rawURL string) (DaemonStatus, error)
func (s *VProxyService) GetApiURL() string
func (s *VProxyService) StartDaemon() (DaemonStatus, error)
func (s *VProxyService) StopDaemon() (DaemonStatus, error)
```

### HTTP `/api/*` 透明转发契约
- 当 Wails WebView 请求 `/api/traces`、`/api/config` 等 `/api/` 前缀路径时，自定义 `http.Handler` 中间件将其反向代理/转发到当前配置的 `ApiURL`（超时 5s）。
- 若 Daemon 未启动或不可达，返回 `502 Bad Gateway` 及结构化 JSON 错误 `{"error": "...", "api_url": "..."}`，前端/托盘平滑提示“未连接到 Daemon”，不崩溃、不阻塞。
- 其余静态路径从 `frontend.DistFS` 提供服务，并支持 SPA Fallback（回退至 `index.html`）。

---

## 3. Acceptance Criteria (BDD)

### Feature: 零回归隔离与独立构建

#### Scenario 1: [SPEC-GUI-001] 现有 CLI 与核心构建零影响
- **Given** 仓库已集成 `cmd/vproxy-gui`
- **When** 执行 `go test ./...`、`./scripts/check.sh` 与 `task build`
- **Then** 根目录 `go.mod` 不包含 Wails/WebKit 依赖，`cmd/vproxy` 所有原有命令与测试 100% 通过。

#### Scenario 2: [SPEC-GUI-002] 复用前端资源与 `/api/*` 代理转发
- **Given** `vproxy` Daemon 在 `http://127.0.0.1:38899` 运行并开启 Web UI
- **When** `vproxy-gui` 启动并收到 WebView 对 `/api/traces` 或 `/api/config` 的请求
- **Then** 请求被正确转发至 `http://127.0.0.1:38899/api/...` 并原样返回响应头与 Body；静态页面从 `frontend.DistFS` 加载。

#### Scenario 3: [SPEC-GUI-003] Daemon 不可达时的容错降级
- **Given** `vproxy` Daemon 未启动或 `ApiURL` 端口不可达
- **When** `VProxyService.GetStatus()` 被调用或 WebView 请求 `/api/*`
- **Then** `GetStatus()` 返回 `Connected: false` 与明确的 `LastError`；`/api/*` 返回 HTTP 502 JSON 错误，GUI 进程与托盘保持稳定运行不闪退。

#### Scenario 4: [SPEC-GUI-004] 系统托盘与窗口隐藏行为
- **Given** `vproxy-gui` 正在运行
- **When** 用户点击主窗口关闭按钮，或通过托盘菜单操作
- **Then** 关闭按钮仅隐藏主窗口至系统托盘（不退出进程）；托盘菜单提供「显示主窗口」「连接状态」「在浏览器中打开」「退出」操作。

#### Scenario 5: [SPEC-GUI-005] ApiURL 校验与动态切换
- **Given** 用户或前端调用 `SetApiURL(url)`
- **When** 传入合法的 `http://` 或 `https://` URL 时更新目标地址并立即探测健康状态；传入非法 URL（非 http/https 或空字符串）时拒绝修改并返回 error。

---

### Feature: UI 驱动启停、跨平台提权与退出自动清理

#### Scenario 6: [SPEC-GUI-006] 查找内置/同级 `vproxy` 二进制并提权启动
- **Given** 用户通过 UI 或托盘菜单触发「启动代理 (`StartDaemon`)」
- **When** 系统探测到 `vproxy` 可执行文件（优先 `vproxy-gui` 同级目录，其次系统 `PATH`）且当前 Daemon 未连接
- **Then** 根据当前操作系统构造提权命令启动 `vproxy init`（macOS 使用 `osascript` 管理员授权弹窗、Linux 使用 `pkexec`、Windows 使用 UAC `RunAs`），并标记 `ManagedByGUI = true`。

#### Scenario 7: [SPEC-GUI-007] 停止代理与退出自动清理环境
- **Given** `vproxy-gui` 当前会话启动了 Daemon（`ManagedByGUI == true`）
- **When** 用户点击托盘「停止代理 (`StopDaemon`)」或点击「退出 (`Quit`)」
- **Then** 自动执行 `vproxy clean`（必要时提权）清理 TUN 网卡、路由表与 iptables/cgroup 规则，并重置 `ManagedByGUI = false` 后再退出应用。若 Daemon 为外部独立启动（`ManagedByGUI == false`），直接退出 GUI 时不强行中断外部服务。

#### Scenario 8: [SPEC-GUI-008] 单步安装包含 CLI + GUI
- **Given** 用户通过 Homebrew Cask (`vproxy-gui`) 或 Winget 安装
- **When** 安装完成
- **Then** macOS Cask 通过 `depends_on formula: "qtopie/tap/vproxy"` 自动同时安装 `vproxy` CLI，用户无需额外手动安装第二份包即可直接在 UI 中启停代理。
