#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 5 ]]; then
  echo "Usage: $0 <version_tag> <arch> <vproxy_bin> <vproxy_gui_bin> <out_dir>" >&2
  exit 1
fi

TAG="$1"
VERSION="${TAG#v}"
ARCH="$2"
VPROXY_BIN="$3"
VPROXY_GUI_BIN="$4"
OUT_DIR="$5"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ICON_SRC="${ROOT_DIR}/cmd/vproxy-gui/assets/icon.png"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

PKG_ROOT="${WORK_DIR}/pkg"
mkdir -p "${PKG_ROOT}/DEBIAN" \
  "${PKG_ROOT}/usr/bin" \
  "${PKG_ROOT}/usr/share/applications" \
  "${PKG_ROOT}/usr/share/icons/hicolor/256x256/apps"

install -m 0755 "$VPROXY_BIN" "${PKG_ROOT}/usr/bin/vproxy"
install -m 0755 "$VPROXY_GUI_BIN" "${PKG_ROOT}/usr/bin/vproxy-gui"

if [[ -f "$ICON_SRC" ]]; then
  install -m 0644 "$ICON_SRC" "${PKG_ROOT}/usr/share/icons/hicolor/256x256/apps/vproxy-gui.png"
fi

cat > "${PKG_ROOT}/usr/share/applications/vproxy-gui.desktop" <<'EOF'
[Desktop Entry]
Name=vproxy Console
Comment=Lightweight transparent proxy server and desktop console
Exec=/usr/bin/vproxy-gui
Icon=vproxy-gui
Terminal=false
Type=Application
Categories=Network;Utility;
StartupWMClass=vproxy-gui
EOF

cat > "${PKG_ROOT}/DEBIAN/control" <<EOF
Package: vproxy-gui
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: qtopie <qtopie.rw@gmail.com>
Homepage: https://github.com/qtopie/vproxy
Depends: libgtk-4-1, libwebkitgtk-6.0-4, pkexec | policykit-1
Description: Lightweight transparent proxy server, CLI wrapper, and desktop console
 vproxy is a high-performance, lightweight, multi-platform transparent proxy
 server and wrapper tool written in Go. It includes the CLI/daemon (vproxy)
 with Cgroup/eBPF/iptables interception and the Wails v3 desktop console
 (vproxy-gui).
EOF

mkdir -p "$OUT_DIR"
OUT_DEB="${OUT_DIR}/vproxy-gui_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "$PKG_ROOT" "$OUT_DEB" >/dev/null
echo "Built ${OUT_DEB}"
