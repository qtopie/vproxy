# RFC-0002: Cross-Platform Git (HTTPS + SSH) Support via `vproxy connect` & `RunWrapper`

- **Status:** Approved (已批准并纳入 Review 修正)
- **Target Platforms:** Linux, macOS (`darwin`), Windows (`windows`)
- **Related Files:** `cmd/vproxy/main.go`, `internal/app.go`, `internal/handler.go`

---

## 1. Problem & Root Cause (问题背景与根因)

当前 `vproxy` 对 `git` 的支持存在两个断层，导致 `git push` / `git fetch` 在使用 SSH Remote（如 `git@github.com:user/repo.git`）时失败：

1. **`RunWrapper` 仅注入了 HTTP 代理，未处理 Git SSH：**
   - 在 `internal/app.go` 的 `RunWrapper` 中，`git` 命中了白名单（`case "curl", "git", ...`），fast-path 仅向子进程注入了 `http_proxy` / `https_proxy` / `HTTP_PROXY` / `HTTPS_PROXY`。
   - 当 Git 使用 `ssh://` 或 `git@host:repo.git` 时，底层拉起 `ssh`（TCP 22 端口），`ssh` **完全忽略** `http_proxy` 环境变量。
   - 此外，在 Windows 上 `filepath.Base(cmdName)` 可能为 `git.exe`，仅匹配 `"git"` 会漏掉 `git.exe`。

2. **依赖系统 `nc` 不具备跨平台一致性，且透明代理（eBPF）模式下 22 端口规则匹配受限：**
   - 依赖 `nc -X connect` / `nc -X 5` 在不同平台与发行版间参数不兼容（OpenBSD netcat、GNU netcat、nmap ncat 差异大，Windows 默认无 `nc`）。
   - 在 Linux eBPF 模式下，若父进程（如 `agy`）在 `vproxy` cgroup 中，子进程 `ssh` 会被透明劫持到 `TransPort: 10080`；由于 `handler.go` 的 `forward()` 仅对 `443` 端口做 `sniffSNI`，且进程名为 `ssh` 而非 `git`，容易落入 `FINAL,DIRECT` 并导致 `Connection closed by 127.0.0.1 port 10080`。

---

## 2. Proposed Solution (优化方案：方案 1 + 方案 2)

### 2.1 新增内置跨平台子命令：`vproxy connect <host> <port>`（方案 2）

在 `cmd/vproxy/main.go` 中新增 `connect` 子命令，取代外部 `nc` / `socat` / `connect.exe` 作为 OpenSSH `ProxyCommand`：

```text
ssh ──(stdin/stdout)──▶ vproxy connect %h %p ──(HTTP CONNECT)──▶ 127.0.0.1:<LocalHTTP> ──▶ 目标:22
```

#### 核心实现逻辑
1. 解析参数 `<host>` 和 `<port>`（支持在 `connect` 后使用独立 `FlagSet` 传入 `--http` 或通过 `VPROXY_HTTP_ADDR` 环境变量覆盖，默认 `127.0.0.1:8118`）。
2. 使用 `net.JoinHostPort(host, port)` 拼接目标地址（兼容 IPv6），TCP 连接本地或指定 HTTP 代理（支持 `host:port` 与 `http://[user:pass@]host:port`），在握手超时（15s）内发送标准握手：
   ```http
   CONNECT <host>:<port> HTTP/1.1\r\nHost: <host>:<port>\r\n\r\n
   ```
   使用 `http.ReadResponse(br, &http.Request{Method: http.MethodConnect})` 校验响应状态码为 `200`，清除 deadline，并将 `br` 中可能预读的剩余字节（`br.Buffered() > 0`）先转发给 `os.Stdout`，避免丢失 SSH banner 字节。
3. 双向流桥接（不对称关闭语义）：
   - Goroutine 1：`io.Copy(conn, os.Stdin)`，结束后若 `conn` 支持 `CloseWrite()`（如 `*net.TCPConn`）则调用 `CloseWrite()`，继续等待服务端响应排空。
   - Goroutine 2：`io.Copy(os.Stdout, br)`，一旦返回（服务端关闭或出错），主动关闭 `conn` 并退出，避免被阻塞的 `os.Stdin.Read()` 卡死。
4. **Stdout 洁净：** `vproxy connect` 绝不向 `os.Stdout` 输出任何日志，也不自动创建 `/tmp/vproxy-<pid>.log`（仅错误时输出到 `os.Stderr`）。

#### 跨平台注意事项（Linux / macOS / Windows）
- **零外部依赖：** 纯 Go 标准库实现，Windows / macOS / Linux 行为完全一致，不依赖 `nc`。
- **回环连接免疫：** 连接目标是 `127.0.0.1:<LocalHTTP>`，不会触发 eBPF / TUN 自环劫持。
- **Windows 路径与参数安全：** `vproxy.exe` 由 OpenSSH（Git for Windows 自带的 `ssh.exe`）通过 `sh.exe` 拉起时，Go 的 `os.Stdin` / `os.Stdout` 在管道模式下天然为二进制流，无需额外处理 CRLF。

---

### 2.2 优化 `RunWrapper` 对 `git` 的环境变量注入（方案 1）

在 `internal/app.go` 的 `RunWrapper` 中（**同时覆盖** `skipPrivileged` fast-path 与常规启动路径）：

1. **统一命令名归一化与配置端口解析：**
   ```go
   normalizedCmd := strings.TrimSuffix(strings.ToLower(baseName), ".exe")
   ```
   - 在 `RunWrapper` 入口处同步 `a.Config.HttpPort` / `a.Config.SocksPort` 到 `a.LocalHTTP` / `a.LocalSocks`，确保 fast-path 与非 fast-path 均使用真实监听端口。
   - 统一 `RunWrapper` 内全部三处命令名分支，兼容 `git.exe` / `curl.exe` / `code.exe` / `gemini.exe`。

2. **补全代理环境变量（去重写入）：**
   - 保留现有 `http_proxy` / `https_proxy` / `HTTP_PROXY` / `HTTPS_PROXY`（指向 `http://127.0.0.1:<LocalHTTP>` 或非 fast-path 下的 `finalHTTPProxy`）。
   - 仅当 `LocalSocks > 0`（或 `finalSocksProxy != ""`）时补充 `all_proxy` / `ALL_PROXY`。
   - 注入 `VPROXY_HTTP_ADDR` 指向当前 HTTP 代理地址，供子进程 `ssh` 拉起 `vproxy connect` 时继承。
   - **自动注入 `GIT_SSH_COMMAND`（仅当用户环境中尚未设置 `GIT_SSH_COMMAND` 时）：**
     - 通过 `os.Executable()` 获取当前 `vproxy` 可执行文件绝对路径。
     - 使用 `filepath.ToSlash(exePath)` 并对路径中的单引号做 `'\''` 转义，加双引号包裹后嵌入 `ProxyCommand='...'`：
       ```go
       // Linux / macOS: /usr/local/bin/vproxy
       // Windows:       C:/Program Files/vproxy/vproxy.exe
       proxyCmd := fmt.Sprintf("\"%s\" connect %%h %%p", escapedSlashPath)
       gitSSHCmd := fmt.Sprintf("ssh -o ProxyCommand='%s'", proxyCmd)
       ```
     - 注：由于 `vproxy connect` 连接到 `LocalHTTP` 时的客户端进程名为 `vproxy`，规则匹配依赖 `DOMAIN` / `DOMAIN-SUFFIX` 或 `FINAL,PROXY`（若仅配置 `PROCESS,git,PROXY` + `FINAL,DIRECT` 则不会命中）。

3. **复用价值（不加 `vproxy` 前缀直接用 `git` / `ssh`）：**
   用户也可直接在 `~/.ssh/config`（Linux / macOS / Windows 通用）配置：
   ```sshconfig
   Host github.com
     ProxyCommand vproxy connect %h %p
   ```
   即可在任意终端直接运行 `git push`、`ssh -T git@github.com` 走代理。

---

## 3. Verification Plan (验证计划，供后续实现参考)

1. **单元测试：**
   - `cmd/vproxy`: Mock 本地 HTTP CONNECT 代理，验证 `vproxy connect` 的 `CONNECT` 握手、`bufio.Reader` 剩余字节透传、`CloseWrite` 半关闭以及错误状态码（如 403/502）退出码。
   - `internal`: 覆盖 `buildGitEnv` 在 `linux` / `darwin` / `windows` 路径（含带空格路径 `C:\Program Files\vproxy\vproxy.exe`）下生成的 `GIT_SSH_COMMAND`，以及已有 `GIT_SSH_COMMAND` 时不覆盖的逻辑。
2. **跨平台编译检查：**
   - `GOOS=linux go build ./cmd/vproxy`
   - `GOOS=darwin go build ./cmd/vproxy`
   - `GOOS=windows go build ./cmd/vproxy`
3. **端到端验证：**
   - `vproxy git ls-remote git@github.com:qtopie/PulseFn.git`（SSH）与 `https://github.com/qtopie/PulseFn.git`（HTTPS）均正常返回。
