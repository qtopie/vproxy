#!/usr/bin/env bash
set -euo pipefail

REPO="${VPROXY_REPO:-qtopie/vproxy}"
VERSION="latest"
INSTALL_DIR=""
WITH_GUI=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Options:
  -v, --version <tag>   Release tag to install (default: latest, e.g. v1.1.0)
  -d, --dir <path>      Installation directory (default: /usr/local/bin if writable, else ~/.local/bin)
      --with-gui        Also install vproxy-gui desktop binary
      --dry-run         Print resolved download URLs and target directory without downloading
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -v|--version)
      VERSION="${2:?missing version}"
      shift 2
      ;;
    -d|--dir)
      INSTALL_DIR="${2:?missing directory}"
      shift 2
      ;;
    --with-gui)
      WITH_GUI=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

detect_os() {
  case "$(uname -s)" in
    Linux) echo "linux" ;;
    Darwin) echo "darwin" ;;
    *)
      echo "Unsupported OS: $(uname -s)" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      echo "Unsupported architecture: $(uname -m)" >&2
      exit 1
      ;;
  esac
}

resolve_version() {
  if [[ "$VERSION" != "latest" ]]; then
    echo "$VERSION"
    return
  fi
  local tag
  tag="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
  if [[ -z "$tag" ]]; then
    echo "Failed to resolve latest release tag from GitHub API" >&2
    exit 1
  fi
  echo "$tag"
}

verify_sha256() {
  local file="$1"
  local checksums="$2"
  local name
  name="$(basename "$file")"
  local expected
  expected="$(awk -v f="$name" '$2 == f {print $1; exit}' "$checksums")"
  if [[ -z "$expected" ]]; then
    echo "Checksum entry not found for $name" >&2
    exit 1
  fi
  local actual
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  else
    echo "Neither sha256sum nor shasum found" >&2
    exit 1
  fi
  if [[ "$actual" != "$expected" ]]; then
    echo "SHA256 mismatch for $name: expected $expected, got $actual" >&2
    exit 1
  fi
}

OS="$(detect_os)"
ARCH="$(detect_arch)"

if [[ -z "$INSTALL_DIR" ]]; then
  if [[ -w "/usr/local/bin" ]]; then
    INSTALL_DIR="/usr/local/bin"
  else
    INSTALL_DIR="${HOME}/.local/bin"
  fi
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  TAG="$VERSION"
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
  echo "OS=${OS} ARCH=${ARCH} INSTALL_DIR=${INSTALL_DIR}"
  echo "CLI_URL=${BASE_URL}/vproxy_${OS}_${ARCH}.tar.gz"
  if [[ "$WITH_GUI" -eq 1 ]]; then
    echo "GUI_URL=${BASE_URL}/vproxy-gui_${OS}_${ARCH}.tar.gz"
  fi
  exit 0
fi

TAG="$(resolve_version)"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Installing vproxy ${TAG} (${OS}/${ARCH}) into ${INSTALL_DIR}..."
mkdir -p "$INSTALL_DIR"

curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

CLI_ARCHIVE="vproxy_${OS}_${ARCH}.tar.gz"
curl -fsSL "${BASE_URL}/${CLI_ARCHIVE}" -o "${TMP_DIR}/${CLI_ARCHIVE}"
verify_sha256 "${TMP_DIR}/${CLI_ARCHIVE}" "${TMP_DIR}/checksums.txt"
tar -xzf "${TMP_DIR}/${CLI_ARCHIVE}" -C "${TMP_DIR}"
install -m 0755 "${TMP_DIR}/vproxy" "${INSTALL_DIR}/vproxy"
echo "Installed: ${INSTALL_DIR}/vproxy"

if [[ "$WITH_GUI" -eq 1 ]]; then
  GUI_ARCHIVE="vproxy-gui_${OS}_${ARCH}.tar.gz"
  curl -fsSL "${BASE_URL}/${GUI_ARCHIVE}" -o "${TMP_DIR}/${GUI_ARCHIVE}"
  verify_sha256 "${TMP_DIR}/${GUI_ARCHIVE}" "${TMP_DIR}/checksums.txt"
  tar -xzf "${TMP_DIR}/${GUI_ARCHIVE}" -C "${TMP_DIR}"
  install -m 0755 "${TMP_DIR}/vproxy-gui" "${INSTALL_DIR}/vproxy-gui"
  echo "Installed: ${INSTALL_DIR}/vproxy-gui"
fi

if [[ ":${PATH}:" != *":${INSTALL_DIR}:"* ]]; then
  echo "Note: Add ${INSTALL_DIR} to your PATH to run vproxy directly."
fi
