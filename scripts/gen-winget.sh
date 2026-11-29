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
TEMPLATE_DIR="${ROOT_DIR}/packaging/winget"
TARGET_DIR="${OUT_DIR}/manifests/q/qtopie/vproxy/${VERSION}"

lookup_sha_upper() {
  local file="$1"
  local hash
  hash="$(awk -v f="$file" '$2 == f {print toupper($1); exit}' "$CHECKSUMS")"
  if [[ -z "$hash" ]]; then
    echo "Missing checksum for $file in $CHECKSUMS" >&2
    exit 1
  fi
  echo "$hash"
}

SHA_AMD64="$(lookup_sha_upper "vproxy_windows_amd64.zip")"
SHA_ARM64="$(lookup_sha_upper "vproxy_windows_arm64.zip")"

mkdir -p "$TARGET_DIR"

for f in qtopie.vproxy.yaml qtopie.vproxy.locale.en-US.yaml qtopie.vproxy.installer.yaml; do
  sed \
    -e "s/__VERSION__/${VERSION}/g" \
    -e "s/__TAG__/${TAG}/g" \
    -e "s/__SHA256_AMD64__/${SHA_AMD64}/g" \
    -e "s/__SHA256_ARM64__/${SHA_ARM64}/g" \
    "${TEMPLATE_DIR}/${f}" > "${TARGET_DIR}/${f}"
done

echo "Generated Winget manifests in ${TARGET_DIR}"
