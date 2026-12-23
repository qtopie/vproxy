package main

import (
	"bytes"
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const maxGzippedBytes = 2 * 1024 * 1024 // 2 MiB

func TestVproxyzSizeUnder2MB(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping binary size check in short mode")
	}

	out := filepath.Join(t.TempDir(), "vproxyz_linux_arm64")
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", out, ".")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=arm64", "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build linux/arm64 failed: %v\n%s", err, string(b))
	}

	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read built binary: %v", err)
	}

	var buf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		t.Fatalf("new gzip writer: %v", err)
	}
	if _, err := gw.Write(raw); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}

	gzSize := buf.Len()
	t.Logf("vproxyz linux/arm64: raw=%.2f MiB (%d B), gzip-9=%.2f MiB (%d B), limit=%.2f MiB",
		float64(len(raw))/(1024*1024), len(raw),
		float64(gzSize)/(1024*1024), gzSize,
		float64(maxGzippedBytes)/(1024*1024))

	if gzSize > maxGzippedBytes {
		t.Fatalf("vproxyz gzip-9 size %d bytes (%.2f MiB) exceeds 2 MiB limit (%d bytes)",
			gzSize, float64(gzSize)/(1024*1024), maxGzippedBytes)
	}
}

func TestVproxyzNoHeavyDeps(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", ".")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=arm64", "CGO_ENABLED=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps failed: %v\n%s", err, string(out))
	}

	forbidden := []string{
		"gvisor.dev/gvisor",
		"golang.zx2c4.com/wireguard",
		"google.golang.org/grpc",
		"go.opentelemetry.io/",
		"github.com/qtopie/cosmos-plugin-sdk",
		"github.com/hashicorp/go-plugin",
		"github.com/qtopie/vproxy/proxy/tproxy",
		"github.com/qtopie/vproxy/internal/dns",
	}

	var found []string
	for _, line := range strings.Split(string(out), "\n") {
		pkg := strings.TrimSpace(line)
		for _, bad := range forbidden {
			if strings.HasPrefix(pkg, bad) {
				found = append(found, pkg)
				break
			}
		}
	}
	if len(found) > 0 {
		t.Fatalf("forbidden heavy dependencies pulled into cmd/vproxyz:\n%s", strings.Join(found, "\n"))
	}
}
