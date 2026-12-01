# vproxy

`vproxy` is a high-performance, lightweight, multi-platform transparent proxy server and wrapper tool written in Go. It enables transparent redirection of network traffic (TCP and UDP) for any application without requiring proxy environment variables, modification of application settings, or custom wrapper libraries. 

---

## 🚀 Key Features

* **Multi-Platform Support**: Seamless transparent proxying on **Linux**, **macOS**, and **Windows**.
* **Zero-Configuration Wrapping**: Run any target command via `vproxy run <command>` (e.g. `vproxy run curl https://google.com`) to intercept and proxy its traffic cleanly.
* **Hybrid Interception Architectures**:
  * **Linux**: High-performance kernel interception via Cgroup v2, Iptables (`REDIRECT`), and eBPF (`SO_MARK` bypass).
  * **macOS & Windows**: Virtual TUN interfaces (`utun` / `Wintun`) integrated with a `gvisor` userspace TCP/IP stack and OS routing tables.
* **Precision Process Path Matching**: Standard transparent proxies match rules using simple process command names. `vproxy` performs **full executable path matching** (e.g., matching rules to `/Applications/Telegram.app/Contents/MacOS/Telegram` on macOS or `C:\Program Files\Telegram Desktop\Telegram.exe` on Windows) dynamically, preventing name-spoofing attacks.
* **Advanced Rule System**: Filter and route traffic using rich, flexible rulesets supporting IP ranges, domains, full process paths, and action policies (e.g., `DIRECT` or `PROXY`).

---

## 🛠️ Architecture

`vproxy` is engineered to prevent routing loops and ensure absolute stability using native, high-performance platform tools:

```text
[ Target Application ]
          |
          | (TCP / UDP Connect)
          v
======================================================
  INTERCEPTION LAYER (Platform-Specific)
======================================================
  [Linux]                     [macOS / Windows]
  Cgroups v2                  Virtual TUN (utun/Wintun)
  + Iptables REDIRECT         + gvisor TCP/IP Stack
  + eBPF (SO_MARK)            + OS Routing Table Split
          \                          /
           \                        /
            v                      v
        ================================
        [      vproxy Local Server     ]
        ================================
          |
          | (Lookup destination & match rules)
          | (Apply outbound socket bypass tags)
          v
======================================================
  OUTBOUND & UPSTREAM BYPASS
======================================================
  [Linux]                     [macOS]             [Windows]
  SO_MARK 0xff                IP_BOUND_IF         IP_UNICAST_IF
          \                        |                   /
           \                       |                  /
            v                      v                 v
        ================================================
        [            Internet / Outbound Link          ]
        ================================================
```

### 1. Linux Interception (Cgroups & eBPF)
* Uses **Cgroup v2** to isolate the wrapped target process and all its children.
* Leverages **Iptables REDIRECT** on Cgroup matches to route traffic to the local `vproxy` port (`10080`).
* Applies **eBPF socket marking (`SO_MARK = 0xff`)** to downstream sockets created by `vproxy` itself, allowing outbound packets to bypass redirection and avoid routing loops.

### 2. macOS & Windows Interception (TUN & gvisor)
* Initializes a virtual TUN device (`utun` on macOS, `Wintun` on Windows).
* Attaches a **gvisor userspace TCP/IP stack** to the TUN endpoint to handle IP packets efficiently without elevated kernel-level privileges.
* Modifies OS routing tables to route traffic via split subnets (`0.0.0.0/1` and `128.0.0.0/1`) through the TUN interface.
* Implements direct system calls (`IP_BOUND_IF` on macOS, `IP_UNICAST_IF` on Windows via `ws2_32.dll`) to bind `vproxy`'s outbound sockets directly to the physical interface, bypassing the virtual TUN and preventing routing loops.

---

## ⚙️ Configuration & Rules

`vproxy` is configured via a JSON file. By default, it searches for a configuration file in the following order:
1. Manually specified file (via `-c` flag).
2. System-wide global config: `/etc/vproxy/config.json` (on Linux) or `~/.vproxy/config.json` (on macOS/Windows).
3. Local file in the current directory: `vproxy.json`.

### Configuration Example (`/etc/vproxy/config.json` or `vproxy.json`)
```json
{
  "upstreams": [
    "socks5://127.0.0.1:1080"
  ],

  // 1. L4 Routing Rules: determine whether connection is DIRECT or PROXY
  "rules": [
    "PROCESS,/Applications/Telegram.app/Contents/MacOS/Telegram,DIRECT",
    "PROCESS,C:\\Program Files\\Telegram Desktop\\Telegram.exe,DIRECT",
    "google.com,PROXY",
    "github.com,PROXY",
    "FINAL,DIRECT"
  ],

  // 2. L7 Rewrites & Mock: Whistle-style URL rewriting, reverse proxy, and local file mock
  "rewrites": [
    // Regex matching: auto-append request path and query to local dev server
    "/cafe123.cn\\/.*?\\.(html|js|css|png|jpg)/ http://127.0.0.1:3000",

    // Regex capture groups: substitute $1, $2 dynamically
    "/api.example.com\\/v1\\/(.*)/ http://127.0.0.1:8080/v2/$1",

    // Wildcard matching: path substitution
    "https://api.prod.com/service/* http://127.0.0.1:9000/$1",

    // Local static file Mock: return file directly with CORS headers
    "https://api.prod.com/v1/config file:///home/user/mock/config.json"
  ]
}
```

### Syntax Overview

#### 1. L4 Proxy Rules (`rules`)
Rules are parsed and matched top-down to determine connection routing:
* **PROCESS**: Match full process executable path (contains matching, e.g. `PROCESS,Telegram,DIRECT`).
* **Domain / Suffix**: Match domain name and all subdomains (e.g. `google.com,PROXY` matches `google.com` and `*.google.com`).
* **FINAL / DEFAULT**: Default fallback action (`PROXY` or `DIRECT`).

#### 2. L7 Request Rewrites & Mock (`rewrites`)
Whistle-style application layer HTTP/HTTPS interception and local reverse proxying:
* **Regex Rewrite** (`/pattern/flags target`): Full regex matching. If target has no path/query, original request path and query are automatically appended.
* **Capture Groups** (`$1`, `$2`): Dynamic variable backfilling into target URL.
* **Wildcards** (`pattern/* target/$1`): Wildcard asterisk path replacement.
* **Local File Mock** (`pattern file:///path/to/file`): Intercepts request and serves the local file with HTTP 200 and permissive CORS headers.
* **TLS Termination & Protocol Adaptation**: Transparently intercepts inbound HTTPS, decrypts traffic using dynamically generated Root CA certificates, and forwards plain HTTP to local dev servers without requiring local SSL setup.
* **Host-Bucket Indexing**: Evaluates regex rules only against relevant hosts, guaranteeing zero overhead for unrelated traffic.

---

## 🔨 Building from Source

### Prerequisites
* Go 1.21 or newer installed.
* **Windows**: Requires the `wintun.dll` driver installed or placed in the working directory (download from [wintun.net](https://www.wintun.net/)).
* **macOS / Linux**: Administrator (sudo) privileges required for raw socket bind/interface modifications.

### Compilation
Build the binary for your local platform:
```bash
go build -o bin/vproxy ./cmd/vproxy
```

Cross-compile for other platforms:
```bash
# macOS (Intel & Apple Silicon)
GOOS=darwin GOARCH=amd64 go build -o bin/vproxy-darwin-amd64 ./cmd/vproxy
GOOS=darwin GOARCH=arm64 go build -o bin/vproxy-darwin-arm64 ./cmd/vproxy

# Windows (64-bit)
GOOS=windows GOARCH=amd64 go build -o bin/vproxy-windows.exe ./cmd/vproxy

# Linux (64-bit)
GOOS=linux GOARCH=amd64 go build -o bin/vproxy-linux ./cmd/vproxy
```

---

## 💻 Usage

### 1. Initialize Background Service (TUN/System-Wide Mode)
Starts the transparent proxy routing engine globally.
```bash
sudo vproxy init
```

#### Systemd Service configuration (Linux)

To run `vproxy` as a system background service that starts on boot and restarts automatically if it crashes or exits, you can register it as a systemd service.

Create `/etc/systemd/system/vproxy.service` with the following configuration (replace `SUDO_USER` with your normal daily username, which allows non-root commands to perform cgroup migration successfully):

```ini
[Unit]
Description=vproxy Transparent Proxy Server
After=network.target

[Service]
Type=forking
PIDFile=/tmp/vproxy.pid
Environment=SUDO_USER=your_username
ExecStartPre=/usr/local/bin/vproxy clean
ExecStart=/usr/local/bin/vproxy -c /etc/vproxy/config.json init
ExecStop=/usr/local/bin/vproxy clean
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

Then, reload systemd, enable, and start the service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable vproxy
sudo systemctl start vproxy
```

### 2. Wrap Individual Commands (Cgroups-isolated CLI Wrapping)
Run a specific application through `vproxy`'s transparent proxy pipeline:
```bash
# Under Linux (requires CAP_NET_ADMIN privileges, prompts auto-setup on launch)
vproxy curl -v https://google.com
```

### 3. Clear and Tear Down Routing Rules
Restore the original system routing tables and dismantle the virtual TUN interfaces:
```bash
sudo vproxy clean
```

---

## 📦 Installation

### 1. Direct Download & One-Line Install
Download prebuilt CLI (`vproxy`) and Wails v3 desktop GUI (`vproxy-gui`) binaries directly from [GitHub Releases](https://github.com/qtopie/vproxy/releases), or use the one-line installers with automatic SHA256 verification:

**Linux / macOS:**
```bash
# CLI only
curl -fsSL https://raw.githubusercontent.com/qtopie/vproxy/main/scripts/install.sh | bash

# CLI + Desktop GUI (vproxy-gui)
curl -fsSL https://raw.githubusercontent.com/qtopie/vproxy/main/scripts/install.sh | bash -s -- --with-gui
```

**Windows (PowerShell):**
```powershell
# CLI only
irm https://raw.githubusercontent.com/qtopie/vproxy/main/scripts/install.ps1 | iex

# CLI + Desktop GUI (vproxy-gui)
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/qtopie/vproxy/main/scripts/install.ps1))) -WithGui
```

### 2. Windows (Winget)
```powershell
winget install qtopie.vproxy
```

### 3. macOS (Homebrew)
```bash
# CLI
brew install qtopie/tap/vproxy

# Desktop GUI (vproxy-gui; --no-quarantine skips Gatekeeper prompt for unsigned builds)
brew install --cask --no-quarantine qtopie/tap/vproxy-gui
```
> **Note for macOS:** `vproxy` and `vproxy-gui` are currently unsigned. If macOS Gatekeeper blocks execution, allow it in **System Settings → Privacy & Security → Open Anyway**, or run `xattr -dr com.apple.quarantine /path/to/vproxy-gui`. Running `sudo vproxy init` also requires administrator privileges for `utun` and routing table setup.

### 4. Ubuntu / Debian (APT / `.deb`)
```bash
# Install via GitHub Pages APT repository
echo "deb [trusted=yes] https://qtopie.github.io/vproxy stable main" | sudo tee /etc/apt/sources.list.d/vproxy.list
sudo apt update && sudo apt install -y vproxy-gui
```
Or install directly from a downloaded `.deb` release artifact:
```bash
sudo apt install ./vproxy-gui_*_amd64.deb
```

---

## 📄 License
This project is licensed under the MIT License.
