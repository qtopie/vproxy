cask "vproxy-gui" do
  arch arm: "arm64", intel: "amd64"

  version "__VERSION__"
  sha256 arm:   "__SHA256_GUI_DARWIN_ARM64__",
         intel: "__SHA256_GUI_DARWIN_AMD64__"

  url "https://github.com/qtopie/vproxy/releases/download/__TAG__/vproxy-gui_darwin_#{arch}.tar.gz"
  name "vproxy Console"
  desc "Wails v3 desktop console for vproxy"
  homepage "https://github.com/qtopie/vproxy"

  depends_on formula: "qtopie/tap/vproxy"

  binary "vproxy-gui"

  caveats <<~EOS
    If macOS Gatekeeper blocks vproxy-gui because it is not notarized, install with:
      brew install --cask --no-quarantine qtopie/tap/vproxy-gui
    Or remove the quarantine attribute after installation:
      xattr -dr com.apple.quarantine "$(brew --prefix)/bin/vproxy-gui"
  EOS
end
