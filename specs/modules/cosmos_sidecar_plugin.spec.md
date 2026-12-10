# Module Spec: VProxy Cosmos-Star Sidecar 插件与集群动态注册 (SPEC-VPROXY-SIDECAR)

- **Status:** Draft (Awaiting Approval)
- **范围:** 在 `vproxy` 仓库中新增 `cosmos-star` Sidecar 插件模式（无 UI），通过 `cosmos-plugin-sdk` (`pluginsdk` + `starclient`) 接入 `cosmos-star` 控制面，并在启动/停止时将代理端点动态注册/注销到 `cosmos-star` 集群中。
- **核心原则:**
  - **无 UI**：不声明 `"ui"` 能力，不提供前端资源或 `CardUIHint`。
  - **控制面与数据面分离**：gRPC Sidecar 仅负责生命周期与状态/规则控制面，HTTP/SOCKS5 代理流量直连数据面端口。

## 1. Overview

`vproxy` 作为独立二进制运行，支持两种接入形态：
1. **CLI / Daemon 模式**（既有）：`cmd/vproxy` 保持完全不变（`vproxy start`、`vproxy init`、`vproxy clean` 等）。
2. **Cosmos-Star Sidecar 插件模式**（新增）：独立入口 `cmd/cosmos-star-plugin`（配合 `plugin.json`），通过 `pluginsdk.Serve(...)` 作为 `cosmos-star` 的 `TypeSidecar` 插件运行。

插件生命周期与集群注册行为：
- `Provision`：加载插件配置（`config_path`、`http_port`、`socks_port`、`advertise_host`、`upstreams`、`rules`），注册 `Invoke` 控制面动作（`get_status`、`get_endpoints`）。
- `Start`：启动 `vproxy` 本地代理服务（HTTP 代理默认使用 `0` 由系统自动分配高位随机端口，避免与系统级 `vproxy.service` 的 `8118` 冲突；可选 SOCKS5），解析对外可达的代理地址，通过 `starclient` 向 `cosmos-star` 集群动态注册代理端点并发布上线事件。
- `Stop` / `Destroy`：优雅停止代理服务，并向 `cosmos-star` 集群注销本节点代理端点、发布下线事件。

## 2. Interface / API Contract

### 2.1 插件身份与清单
- **Plugin ID**: `rw.qtopie.cosmos.vproxy`
- **Name**: `VProxy Network Proxy`
- **Type**: `pluginsdk.TypeSidecar`
- **Capabilities**: 仅 `lifecycle`（不包含 `ui`）
- **Plugin Manifest (`plugin.json`)**: 提供标准 `cosmos-star` Sidecar 插件清单，入口命令为 `cosmos-star-plugin`。

### 2.2 控制面 Invoke 动作
1. **`get_status`**（无入参）：
   - 返回 `{ "running": bool, "http_addr": string, "socks_addr": string, "advertise_host": string, "node_id": string, "registered": bool, "mode": string, "elevated": bool, "needs_elevation": bool, "elevation_reason": string }`。
2. **`get_endpoints`**（无入参）：
   - 返回当前节点对外提供的代理端点列表 `{ "http": "http://<host>:<port>", "socks5": "socks5://<host>:<port>" }`。
3. **`setup_privileges`**（无入参）：
   - **Linux**：通过 `pkexec <cosmos-star-plugin> --setup` 仅执行权限准备（`setcap` + `/sys/fs/cgroup/vproxy` 授权），**不启动后台 daemon**。
   - **Windows / macOS**：因已运行的非特权 Sidecar 子进程无法原地提权，返回 `{ "ok": false, "method": "unsupported_in_place", "message": "..." }`，提示以管理员权限运行宿主或改用标准代理模式。

### 2.4 权限预检与降级契约
- `PluginConfig` 新增 `Mode string`（`"proxy"` 默认 | `"transparent"`）：
  - 当 `Mode == "transparent"` 时，`Start()` 执行权限预检（Windows 检查进程是否 Elevated；Linux 检查 `/sys/fs/cgroup/vproxy` 与进程特权；macOS 检查 euid）。
  - 若权限不足：**绝不阻塞或失败在 `Start()`**，而是自动降级为 `"proxy"`（标准 HTTP/SOCKS5 代理）模式启动，并在 `get_status` 中设置 `needs_elevation: true` 与 `elevation_reason`。

### 2.3 集群动态注册契约 (`starclient`)
- **数据结构 (`ProxyEndpointRecord`)**:
  ```json
  {
    "plugin_id": "rw.qtopie.cosmos.vproxy",
    "node_id": "<hostname-or-node-id>",
    "http_proxy": "http://<advertise_host>:<http_port>",
    "socks_proxy": "socks5://<advertise_host>:<socks_port>",
    "status": "active",
    "updated_at": 1700000000
  }
  ```
- **注册（`Start` 时）**：
  - 写入 `starclient.Store().Set(ctx, "vproxy.endpoint.<node_id>", record)`；
  - 发布事件 `starclient.Events().Publish(ctx, "cluster.proxy.registered", record)`；
  - 若 `starclient` 宿主机暂不可达（如独立单测或离线环境），记录非阻塞告警日志，**不得阻塞或导致代理本身启动失败**。
- **注销（`Stop` / `Destroy` 时）**：
  - 删除 `starclient.Store().Delete(ctx, "vproxy.endpoint.<node_id>")`；
  - 发布事件 `starclient.Events().Publish(ctx, "cluster.proxy.unregistered", record)`（短超时、非阻塞）。

## 3. Acceptance Criteria (BDD)

### Scenario 1: [SPEC-VPROXY-SIDECAR-001] 无 UI 声明与 Sidecar 生命周期
- **Given** 创建 `VProxyPlugin` 实例并调用 `Provision`
- **When** 检查插件元数据与能力
- **Then** `Type()` 为 `TypeSidecar`，不包含 `ui` 能力，且注册了 `get_status` 与 `get_endpoints` 动作

### Scenario 2: [SPEC-VPROXY-SIDECAR-002] Start 启动代理并动态注册到集群
- **Given** 配置了可用的 `http_port` 与 mock `starclient.Client`
- **When** 调用 `Start()`
- **Then** 本地代理端口开始监听，且 `starclient.Store()` 写入了本节点 `ProxyEndpointRecord`，同时发布了 `cluster.proxy.registered` 事件

### Scenario 3: [SPEC-VPROXY-SIDECAR-003] Stop 停止代理并从集群注销
- **Given** `VProxyPlugin` 处于运行且已注册状态
- **When** 调用 `Stop()`
- **Then** 代理端口停止监听，`starclient.Store()` 删除了本节点记录，并发布了 `cluster.proxy.unregistered` 事件

#### Scenario 4: [SPEC-VPROXY-SIDECAR-004] 集群不可达时非阻塞降级
- **Given** `starclient` 返回连接错误
- **When** 调用 `Start()`
- **Then** 本地代理依然正常启动并可用，不因集群注册失败而中断服务

#### Scenario 5: [SPEC-VPROXY-SIDECAR-005] 透明模式权限不足时非阻塞降级并上报 needs_elevation
- **Given** `PluginConfig.Mode` 为 `"transparent"`，但当前进程未提权
- **When** 调用 `Start()` 与 `get_status`
- **Then** `Start()` 降级为 `"proxy"` 模式正常启动；`get_status` 返回 `needs_elevation: true` 与 `mode: "proxy"`

#### Scenario 6: [SPEC-VPROXY-SIDECAR-006] 控制面 setup_privileges 动作（不拉起外部 daemon）
- **Given** 注入了 mock 命令执行器
- **When** 在 Linux 上通过 `Invoke` 调用 `setup_privileges`
- **Then** 仅调用 `pkexec <binary> --setup`（不执行 `init` 也不启动后台 daemon），并返回 `{ "ok": true, "method": "pkexec" }`

#### Scenario 7: [SPEC-VPROXY-SIDECAR-007] 默认分配并注册高位端口，避免与系统级 8118 冲突
- **Given** 未显式指定 `http_port`（或 `127.0.0.1:8118` 已被系统级 `vproxy.service` 占用）
- **When** 调用 `Provision()` 与 `Start()`
- **Then** 本地 HTTP 代理绑定系统分配的可用高位端口（`> 1024` 且不占用 `8118`），`get_endpoints` 与 `starclient.Store()` 注册该高位端口端点并发布 `cluster.proxy.registered` 事件
