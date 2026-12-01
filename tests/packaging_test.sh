#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_OUT="$(mktemp -d)"
trap 'rm -rf "$TMP_OUT"' EXIT

echo "=== 1. Test install.sh --dry-run ==="
DRY_OUT="$("$ROOT_DIR/scripts/install.sh" --version v1.2.3 --with-gui --dry-run)"
echo "$DRY_OUT" | grep -q "CLI_URL=https://github.com/qtopie/vproxy/releases/download/v1.2.3/vproxy_"
echo "$DRY_OUT" | grep -q "GUI_URL=https://github.com/qtopie/vproxy/releases/download/v1.2.3/vproxy-gui_"

echo "=== 2. Test gen-winget.sh ==="
cat > "${TMP_OUT}/checksums.txt" <<'EOF'
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  vproxy_windows_amd64.zip
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  vproxy_windows_arm64.zip
cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc  vproxy_darwin_amd64.tar.gz
dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd  vproxy_darwin_arm64.tar.gz
eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee  vproxy-gui_darwin_amd64.tar.gz
ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff  vproxy-gui_darwin_arm64.tar.gz
EOF

"$ROOT_DIR/scripts/gen-winget.sh" "v1.2.3" "${TMP_OUT}/checksums.txt" "${TMP_OUT}/winget"
WINGET_DIR="${TMP_OUT}/winget/manifests/q/qtopie/vproxy/1.2.3"
test -f "${WINGET_DIR}/qtopie.vproxy.yaml"
test -f "${WINGET_DIR}/qtopie.vproxy.locale.en-US.yaml"
test -f "${WINGET_DIR}/qtopie.vproxy.installer.yaml"
grep -q "PackageVersion: 1.2.3" "${WINGET_DIR}/qtopie.vproxy.yaml"
grep -q "InstallerSha256: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" "${WINGET_DIR}/qtopie.vproxy.installer.yaml"
grep -q "InstallerSha256: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB" "${WINGET_DIR}/qtopie.vproxy.installer.yaml"

echo "=== 3. Test gen-homebrew.sh ==="
"$ROOT_DIR/scripts/gen-homebrew.sh" "v1.2.3" "${TMP_OUT}/checksums.txt" "${TMP_OUT}/homebrew"
test -f "${TMP_OUT}/homebrew/Formula/vproxy.rb"
test -f "${TMP_OUT}/homebrew/Casks/vproxy-gui.rb"
grep -q 'version "1.2.3"' "${TMP_OUT}/homebrew/Formula/vproxy.rb"
grep -q 'sha256 "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"' "${TMP_OUT}/homebrew/Formula/vproxy.rb"
grep -q 'sha256 "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"' "${TMP_OUT}/homebrew/Formula/vproxy.rb"
grep -q 'version "1.2.3"' "${TMP_OUT}/homebrew/Casks/vproxy-gui.rb"
grep -q 'arm:   "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"' "${TMP_OUT}/homebrew/Casks/vproxy-gui.rb"

echo "=== 4. Test snap/snapcraft.yaml structure ==="
SNAP_FILE="${ROOT_DIR}/snap/snapcraft.yaml"
test -f "$SNAP_FILE"
grep -q "^name: vproxy-gui$" "$SNAP_FILE"
grep -q "^base: core24$" "$SNAP_FILE"
grep -q "^confinement: classic$" "$SNAP_FILE"
grep -q "^  vproxy:$" "$SNAP_FILE"
grep -q "^  vproxy-gui:$" "$SNAP_FILE"

echo "=== 5. Test build-deb.sh and gen-apt-repo.sh ==="
MOCK_BIN_DIR="${TMP_OUT}/mock-bins"
mkdir -p "$MOCK_BIN_DIR"
printf '#!/bin/sh\necho vproxy\n' > "${MOCK_BIN_DIR}/vproxy"
printf '#!/bin/sh\necho vproxy-gui\n' > "${MOCK_BIN_DIR}/vproxy-gui"
chmod +x "${MOCK_BIN_DIR}/vproxy" "${MOCK_BIN_DIR}/vproxy-gui"

DEB_OUT="${TMP_OUT}/debs"
"$ROOT_DIR/scripts/build-deb.sh" "v1.2.3" "amd64" "${MOCK_BIN_DIR}/vproxy" "${MOCK_BIN_DIR}/vproxy-gui" "$DEB_OUT"
DEB_FILE="${DEB_OUT}/vproxy-gui_1.2.3_amd64.deb"
test -f "$DEB_FILE"
dpkg-deb -I "$DEB_FILE" | grep -q "Package: vproxy-gui"
dpkg-deb -c "$DEB_FILE" | grep -q "./usr/bin/vproxy"
dpkg-deb -c "$DEB_FILE" | grep -q "./usr/bin/vproxy-gui"
dpkg-deb -c "$DEB_FILE" | grep -q "./usr/share/applications/vproxy-gui.desktop"

if command -v dpkg-scanpackages >/dev/null 2>&1; then
  APT_OUT="${TMP_OUT}/apt-site"
  "$ROOT_DIR/scripts/gen-apt-repo.sh" "$DEB_OUT" "$APT_OUT"
  test -f "${APT_OUT}/dists/stable/Release"
  test -f "${APT_OUT}/dists/stable/main/binary-amd64/Packages.gz"
  test -f "${APT_OUT}/index.html"
fi

echo "✅ All packaging tests passed!"
