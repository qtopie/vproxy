#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "Usage: $0 <version_tag> <checksums_file> <output_dir>" >&2
  exit 1
fi

TAG="$1"
VERSION="${TAG#v}"
CHECKSUMS="$2"
OUT_DIR="$3"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TEMPLATE_DIR="${ROOT_DIR}/packaging/homebrew"

lookup_sha_lower() {
  local file="$1"
  local hash
  hash="$(awk -v f="$file" '$2 == f {print tolower($1); exit}' "$CHECKSUMS")"
  if [[ -z "$hash" ]]; then
    echo "0000000000000000000000000000000000000000000000000000000000000000"
    return
  fi
  echo "$hash"
}

SHA_DARWIN_AMD64="$(lookup_sha_lower "vproxy_darwin_amd64.tar.gz")"
SHA_DARWIN_ARM64="$(lookup_sha_lower "vproxy_darwin_arm64.tar.gz")"
SHA_LINUX_AMD64="$(lookup_sha_lower "vproxy_linux_amd64.tar.gz")"
SHA_LINUX_ARM64="$(lookup_sha_lower "vproxy_linux_arm64.tar.gz")"
SHA_GUI_DARWIN_AMD64="$(lookup_sha_lower "vproxy-gui_darwin_amd64.tar.gz")"
SHA_GUI_DARWIN_ARM64="$(lookup_sha_lower "vproxy-gui_darwin_arm64.tar.gz")"

mkdir -p "${OUT_DIR}/Formula" "${OUT_DIR}/Casks"

sed \
  -e "s/__VERSION__/${VERSION}/g" \
  -e "s/__TAG__/${TAG}/g" \
  -e "s/__SHA256_DARWIN_AMD64__/${SHA_DARWIN_AMD64}/g" \
  -e "s/__SHA256_DARWIN_ARM64__/${SHA_DARWIN_ARM64}/g" \
  -e "s/__SHA256_LINUX_AMD64__/${SHA_LINUX_AMD64}/g" \
  -e "s/__SHA256_LINUX_ARM64__/${SHA_LINUX_ARM64}/g" \
  "${TEMPLATE_DIR}/Formula/vproxy.rb" > "${OUT_DIR}/Formula/vproxy.rb"

sed \
  -e "s/__VERSION__/${VERSION}/g" \
  -e "s/__TAG__/${TAG}/g" \
  -e "s/__SHA256_GUI_DARWIN_AMD64__/${SHA_GUI_DARWIN_AMD64}/g" \
  -e "s/__SHA256_GUI_DARWIN_ARM64__/${SHA_GUI_DARWIN_ARM64}/g" \
  "${TEMPLATE_DIR}/Casks/vproxy-gui.rb" > "${OUT_DIR}/Casks/vproxy-gui.rb"

echo "Generated Homebrew Formula and Cask in ${OUT_DIR}"
