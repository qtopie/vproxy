class Vproxy < Formula
  desc "Lightweight multi-platform transparent proxy server and CLI wrapper"
  homepage "https://github.com/qtopie/vproxy"
  version "__VERSION__"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/qtopie/vproxy/releases/download/__TAG__/vproxy_darwin_arm64.tar.gz"
      sha256 "__SHA256_DARWIN_ARM64__"
    else
      url "https://github.com/qtopie/vproxy/releases/download/__TAG__/vproxy_darwin_amd64.tar.gz"
      sha256 "__SHA256_DARWIN_AMD64__"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/qtopie/vproxy/releases/download/__TAG__/vproxy_linux_arm64.tar.gz"
      sha256 "__SHA256_LINUX_ARM64__"
    else
      url "https://github.com/qtopie/vproxy/releases/download/__TAG__/vproxy_linux_amd64.tar.gz"
      sha256 "__SHA256_LINUX_AMD64__"
    end
  end

  def install
    bin.install "vproxy"
  end

  test do
    assert_match "vproxy version", shell_output("#{bin}/vproxy version")
  end
end
