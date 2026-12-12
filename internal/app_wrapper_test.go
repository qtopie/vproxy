package internal

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
)

func TestShouldUseTransparentWrapperFastPath(t *testing.T) {
	tests := []struct {
		name             string
		skipPrivileged   bool
		needsEbpf        bool
		needsTransparent bool
		want             bool
	}{
		{
			name:             "daemon running with transparent ebpf wrapper",
			skipPrivileged:   true,
			needsEbpf:        true,
			needsTransparent: true,
			want:             true,
		},
		{
			name:             "no background daemon",
			skipPrivileged:   false,
			needsEbpf:        true,
			needsTransparent: true,
			want:             false,
		},
		{
			name:             "proxy-aware tool without ebpf",
			skipPrivileged:   true,
			needsEbpf:        false,
			needsTransparent: false,
			want:             false,
		},
		{
			name:             "tun mode without ebpf",
			skipPrivileged:   true,
			needsEbpf:        false,
			needsTransparent: true,
			want:             false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := shouldUseTransparentWrapperFastPath(tc.skipPrivileged, tc.needsEbpf, tc.needsTransparent)
			if got != tc.want {
				t.Fatalf("shouldUseTransparentWrapperFastPath(%v, %v, %v) = %v, want %v",
					tc.skipPrivileged, tc.needsEbpf, tc.needsTransparent, got, tc.want)
			}
		})
	}
}

func TestRunWrapper_TransparentFastPathSkipsServerManagerAndDialerControl(t *testing.T) {
	// Mock a SOCKS5 upstream listener to count any probe connections.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer ln.Close()

	var probeCount atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			probeCount.Add(1)
			_ = c.Close()
		}
	}()

	// Create a temporary PID file simulating a running background daemon.
	pidPath := filepath.Join(t.TempDir(), "vproxy.pid")
	if err := os.WriteFile(pidPath, []byte("12345\n"), 0644); err != nil {
		t.Fatalf("failed to write pid file: %v", err)
	}

	origPIDFn := getPIDFilePath
	getPIDFilePath = func() string { return pidPath }
	defer func() { getPIDFilePath = origPIDFn }()

	origDialerControl := GetDialerControl()
	SetDialerControl(nil)
	defer SetDialerControl(origDialerControl)

	enableEbpf := false
	app := &App{
		Config: &Config{
			Upstreams:    []string{"socks5://" + ln.Addr().String()},
			TestInterval: 30,
			EnableEbpf:   &enableEbpf,
		},
	}

	args := []string{"sh", "-c", "exit 0"}
	if runtime.GOOS == "windows" {
		args = []string{"cmd", "/c", "exit", "0"}
	}
	app.RunWrapper(args)

	_ = ln.Close()
	<-done

	if got := probeCount.Load(); got != 0 {
		t.Fatalf("expected 0 upstream probe connections in transparent fast-path, got %d", got)
	}
	if GetDialerControl() != nil {
		t.Fatalf("expected GetDialerControl() to remain nil in unprivileged transparent fast-path")
	}
}

func TestBuildTransparentWrapperEnv_IncludesWrapperMarker(t *testing.T) {
	app := &App{
		LocalHTTP:  8118,
		LocalSocks: 0,
	}
	env := app.buildTransparentWrapperEnv()
	m := envToMap(env)

	wantProxy := "http://vproxy-wrapper:1@127.0.0.1:8118"
	for _, key := range []string{"http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"} {
		if m[key] != wantProxy {
			t.Fatalf("%s = %q, want %q", key, m[key], wantProxy)
		}
	}
	if m["VPROXY_WRAPPER"] != "1" {
		t.Fatalf("VPROXY_WRAPPER = %q, want %q", m["VPROXY_WRAPPER"], "1")
	}
}
