# Module Spec: 多平台分发与直接安装体系 (Distribution & Packaging)

## 1. Overview
本模块定义 `vproxy`（CLI/Daemon）与 `vproxy-gui`（Wails v3 桌面客户端）的标准化多平台分发体系，覆盖以下 4 种官方安装渠道：
1. **直接下载安装（Direct Download & One-Line Install）**：GitHub Releases 原生二进制压缩包 + SHA256 校验 + Linux/macOS (`scripts/install.sh`) 与 Windows (`scripts/install.ps1`) 一键安装脚本。
2. **Windows Winget (`winget`)**：标准三文件 Manifest 模板与自动生成脚本（`packaging/winget/` + `scripts/gen-winget.sh`）。
3. **macOS Homebrew (`brew`)**：CLI Formula 与 GUI Cask 模板及自动生成脚本（`packaging/homebrew/` + `scripts/gen-homebrew.sh`）。
4. **Ubuntu Snap (`snap`)**：标准 `snap/snapcraft.yaml` 打包配置（支持 `vproxy` CLI/Daemon 与 `vproxy-gui` 桌面入口），并产出可离线安装的 `.snap` 包。

---

## 2. Architecture & File Layout

```text
vproxy/
├── snap/
│   └── snapcraft.yaml                  # Ubuntu Snap 打包清单 (classic confinement)
├── packaging/
│   ├── winget/
│   │   ├── qtopie.vproxy.yaml          # Winget 主版本清单模板
│   │   ├── qtopie.vproxy.locale.en-US.yaml
│   │   └── qtopie.vproxy.installer.yaml
│   └── homebrew/
│       ├── Formula/vproxy.rb           # macOS/Linux Homebrew CLI Formula 模板
│       └── Casks/vproxy-gui.rb         # macOS Homebrew GUI Cask 模板
├── scripts/
│   ├── install.sh                      # Linux/macOS 一键下载校验安装脚本
│   ├── install.ps1                     # Windows PowerShell 一键下载校验安装脚本
│   ├── gen-winget.sh                   # 基于版本与 checksums.txt 生成 Winget Manifest
│   └── gen-homebrew.sh                 # 基于版本与 checksums.txt 生成 Brew Formula/Cask
└── .github/workflows/release.yml       # 多平台原生构建 (CLI + GUI) 与分发产物发布
```

---

## 3. Acceptance Criteria (BDD)

### Feature: 直接下载与一键安装脚本

#### Scenario 1: [SPEC-DIST-001] Linux/macOS 一键安装脚本 (`scripts/install.sh`)
- **Given** 用户在 Linux (`amd64`/`arm64`) 或 macOS (`amd64`/`arm64`) 运行 `scripts/install.sh`
- **When** 指定版本（或默认 `latest`）并选择安装组件（默认 `vproxy`，可选 `--with-gui`）
- **Then** 脚本自动识别 OS/Arch、下载对应 Release 压缩包与 `checksums.txt`、执行 SHA256 校验，并将二进制安装到目标目录（默认 `/usr/local/bin` 或 `$HOME/.local/bin`）。

#### Scenario 2: [SPEC-DIST-002] Windows 一键安装脚本 (`scripts/install.ps1`)
- **Given** 用户在 Windows (`amd64`/`arm64`) 运行 `scripts/install.ps1`
- **When** 执行安装（默认安装 `vproxy.exe`，可选 `-WithGui` 安装 `vproxy-gui.exe`）
- **Then** 脚本自动下载对应 `.zip` 与 `checksums.txt`、校验 SHA256、解压至 `%LOCALAPPDATA%\vproxy\bin` 并将其加入用户级 `PATH`。

---

### Feature: 包管理器清单与自动生成

#### Scenario 3: [SPEC-DIST-003] Windows Winget Manifest 生成
- **Given** 给定版本号（如 `v1.1.0`）与包含 `vproxy_windows_amd64.zip` / `vproxy_windows_arm64.zip` 的 `checksums.txt`
- **When** 运行 `scripts/gen-winget.sh <version> <checksums_file> <out_dir>`
- **Then** 生成合法的 Winget 1.6.0 三文件清单（`qtopie.vproxy.yaml`、`qtopie.vproxy.locale.en-US.yaml`、`qtopie.vproxy.installer.yaml`），包含正确的版本号、下载 URL 与大写 SHA256 哈希。

#### Scenario 4: [SPEC-DIST-004] macOS Homebrew Formula & Cask 生成
- **Given** 给定版本号与包含 `darwin_amd64` / `darwin_arm64` 产物的 `checksums.txt`
- **When** 运行 `scripts/gen-homebrew.sh <version> <checksums_file> <out_dir>`
- **Then** 生成有效的 `Formula/vproxy.rb` 与 `Casks/vproxy-gui.rb`，精确填充对应架构的 URL 与小写 SHA256 哈希。

#### Scenario 5: [SPEC-DIST-005] Ubuntu Snap 声明文件 (`snap/snapcraft.yaml`)
- **Given** `snap/snapcraft.yaml` 配置
- **When** 校验其结构与字段
- **Then** 包含 `name: vproxy-gui`、`confinement: classic`、`base: core24`，声明 `vproxy` 与 `vproxy-gui` 两个 `apps` 入口以及 `amd64`/`arm64` 架构支持。

---

### Feature: CI/CD 多平台自动化构建

#### Scenario 6: [SPEC-DIST-006] GitHub Actions 多平台 CLI + GUI 产物发布
- **Given** 推送 `v*` 标签触发 `.github/workflows/release.yml`
- **When** CI 流水线执行完成
- **Then** 在原有的 Linux/macOS/Windows CLI 产物之外，分别在 `ubuntu-latest`、`macos-latest`、`windows-latest` 上原生构建 `vproxy-gui` 产物、生成 Winget/Homebrew 清单包并统一上传至 GitHub Release；若配置了对应密钥则自动发布至 Snap Store / Homebrew Tap。

#### Scenario 7: [SPEC-DIST-007] Debian/Ubuntu `.deb` 打包与 GitHub Pages APT 源发布
- **Given** 已编译的 Linux `vproxy` 与 `vproxy-gui` 二进制及版本号（如 `v1.2.0`）
- **When** 运行 `scripts/build-deb.sh` 与 `scripts/gen-apt-repo.sh`
- **Then** 生成包含 `/usr/bin/vproxy`、`/usr/bin/vproxy-gui`、`.desktop` 桌面快捷方式与图标的 `.deb` 包，并生成包含 `dists/stable/Release`、`Packages.gz` 及安装指引 `index.html` 的标准 APT 仓库目录，由 CI 推送至 `gh-pages` 分支。
