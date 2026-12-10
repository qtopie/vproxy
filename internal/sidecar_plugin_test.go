package internal

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/qtopie/cosmos-plugin-sdk/pluginsdk"
	"github.com/qtopie/cosmos-plugin-sdk/starclient"
)

type failingRoundTripper struct{}

func (failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("cluster unreachable")
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// [SPEC-VPROXY-SIDECAR-001] 无 UI 声明与 Sidecar 生命周期
func TestVProxyPlugin_SPEC_VPROXY_SIDECAR_001_NoUIAndCapabilities(t *testing.T) {
	mockStar := starclient.NewMockClient()
	p := NewVProxyPlugin(mockStar)

	if p.ID() != SidecarPluginID {
		t.Fatalf("ID() = %q, want %q", p.ID(), SidecarPluginID)
	}
	if p.Type() != pluginsdk.TypeSidecar {
		t.Fatalf("Type() = %v, want %v", p.Type(), pluginsdk.TypeSidecar)
	}

	caps := p.Capabilities()
	for _, c := range caps {
		if c == "ui" {
			t.Fatalf("plugin must not declare 'ui' capability, got %v", caps)
		}
	}
	if len(caps) != 1 || caps[0] != "lifecycle" {
		t.Fatalf("Capabilities() = %v, want [lifecycle]", caps)
	}

	cfgBytes, _ := json.Marshal(PluginConfig{
		NodeID:   "test-node",
		HTTPPort: freeTCPPort(t),
	})
	if err := p.Provision(p.ProvisionContext(cfgBytes)); err != nil {
		t.Fatalf("Provision failed: %v", err)
	}

	// Verify control-plane actions are registered
	statusRaw, err := p.Invoke(context.Background(), "get_status", nil)
	if err != nil {
		t.Fatalf("get_status failed: %v", err)
	}
	var status PluginStatus
	if err := json.Unmarshal(statusRaw, &status); err != nil {
		t.Fatalf("unmarshal get_status: %v", err)
	}
	if status.Running {
		t.Errorf("expected Running=false before Start")
	}
	if status.NodeID != "test-node" {
		t.Errorf("NodeID = %q, want %q", status.NodeID, "test-node")
	}
}

// [SPEC-VPROXY-SIDECAR-002 & 003] Start 启动代理并动态注册到集群，Stop 注销
func TestVProxyPlugin_SPEC_VPROXY_SIDECAR_002_003_StartRegisterAndStopUnregister(t *testing.T) {
	mockStar := starclient.NewMockClient()
	p := NewVProxyPlugin(mockStar)

	httpPort := freeTCPPort(t)
	socksPort := freeTCPPort(t)
	cfgBytes, _ := json.Marshal(PluginConfig{
		NodeID:        "edge-node-1",
		HTTPPort:      httpPort,
		SocksPort:     socksPort,
		AdvertiseHost: "192.168.50.10",
		Rules:         []string{"FINAL,DIRECT"},
	})
	if err := p.Provision(p.ProvisionContext(cfgBytes)); err != nil {
		t.Fatalf("Provision failed: %v", err)
	}

	// Subscribe to cluster registration/unregistration events
	regCh := make(chan ProxyEndpointRecord, 1)
	unregCh := make(chan ProxyEndpointRecord, 1)
	sub1, err := mockStar.Events().Subscribe(context.Background(), TopicProxyRegistered, func(_ context.Context, _ string, data []byte) error {
		var rec ProxyEndpointRecord
		if err := json.Unmarshal(data, &rec); err == nil {
			regCh <- rec
		}
		return nil
	})
	if err != nil {
		t.Fatalf("subscribe registered: %v", err)
	}
	defer sub1.Unsubscribe()

	sub2, err := mockStar.Events().Subscribe(context.Background(), TopicProxyUnregistered, func(_ context.Context, _ string, data []byte) error {
		var rec ProxyEndpointRecord
		if err := json.Unmarshal(data, &rec); err == nil {
			unregCh <- rec
		}
		return nil
	})
	if err != nil {
		t.Fatalf("subscribe unregistered: %v", err)
	}
	defer sub2.Unsubscribe()

	// Start
	if err := p.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = p.Stop() }()

	// Verify endpoints via get_endpoints
	epRaw, err := p.Invoke(context.Background(), "get_endpoints", nil)
	if err != nil {
		t.Fatalf("get_endpoints failed: %v", err)
	}
	var ep EndpointsResponse
	if err := json.Unmarshal(epRaw, &ep); err != nil {
		t.Fatalf("unmarshal get_endpoints: %v", err)
	}
	if !strings.HasPrefix(ep.HTTP, "http://192.168.50.10:") {
		t.Errorf("HTTP endpoint = %q, want prefix http://192.168.50.10:", ep.HTTP)
	}
	if !strings.HasPrefix(ep.SOCKS5, "socks5://192.168.50.10:") {
		t.Errorf("SOCKS5 endpoint = %q, want prefix socks5://192.168.50.10:", ep.SOCKS5)
	}

	// Verify local HTTP port is actually listening
	conn, err := net.DialTimeout("tcp", p.ph.httpLn.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("expected HTTP proxy listener to be active: %v", err)
	}
	_ = conn.Close()

	// Verify Store has registered record
	rawStored, _, err := mockStar.Store().Get(context.Background(), endpointStoreKey("edge-node-1"))
	if err != nil || len(rawStored) == 0 {
		t.Fatalf("expected store record for edge-node-1 (len=%d, err=%v)", len(rawStored), err)
	}
	var stored ProxyEndpointRecord
	if err := json.Unmarshal(rawStored, &stored); err != nil {
		t.Fatalf("unmarshal stored record: %v", err)
	}
	if stored.HTTPProxy != ep.HTTP || stored.Status != "active" {
		t.Errorf("unexpected stored record: %+v", stored)
	}

	// Verify registered event was published
	select {
	case ev := <-regCh:
		if ev.NodeID != "edge-node-1" || ev.HTTPProxy != ep.HTTP {
			t.Errorf("unexpected registered event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for cluster.proxy.registered event")
	}

	// Stop -> must unregister
	if err := p.Stop(); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	rawAfterStop, _, err := mockStar.Store().Get(context.Background(), endpointStoreKey("edge-node-1"))
	if err == nil && len(rawAfterStop) > 0 {
		t.Errorf("expected store record to be deleted after Stop, still found: %s", string(rawAfterStop))
	}

	select {
	case ev := <-unregCh:
		if ev.NodeID != "edge-node-1" || ev.Status != "stopped" {
			t.Errorf("unexpected unregistered event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for cluster.proxy.unregistered event")
	}
}

// [SPEC-VPROXY-SIDECAR-004] 集群不可达时非阻塞降级
func TestVProxyPlugin_SPEC_VPROXY_SIDECAR_004_ClusterUnreachableNonBlocking(t *testing.T) {
	offlineStar := starclient.NewClient(starclient.WithTransport(failingRoundTripper{}))
	p := NewVProxyPlugin(offlineStar)

	cfgBytes, _ := json.Marshal(PluginConfig{
		NodeID:   "offline-node",
		HTTPPort: freeTCPPort(t),
	})
	if err := p.Provision(p.ProvisionContext(cfgBytes)); err != nil {
		t.Fatalf("Provision failed: %v", err)
	}

	// Start must succeed even when starclient fails
	if err := p.Start(); err != nil {
		t.Fatalf("Start should not fail when cluster is unreachable: %v", err)
	}
	defer func() { _ = p.Stop() }()

	statusRaw, err := p.Invoke(context.Background(), "get_status", nil)
	if err != nil {
		t.Fatalf("get_status failed: %v", err)
	}
	var status PluginStatus
	_ = json.Unmarshal(statusRaw, &status)
	if !status.Running {
		t.Errorf("expected Running=true despite offline cluster")
	}
	if status.Registered {
		t.Errorf("expected Registered=false when cluster is unreachable")
	}
}

// [SPEC-VPROXY-SIDECAR-005] 透明模式权限不足时非阻塞降级并上报 needs_elevation
func TestVProxyPlugin_SPEC_VPROXY_SIDECAR_005_TransparentDowngradeWhenUnprivileged(t *testing.T) {
	mockStar := starclient.NewMockClient()
	p := NewVProxyPlugin(mockStar)
	p.privCheck = func(string) (bool, string) {
		return false, "requires administrator privileges"
	}

	cfgBytes, _ := json.Marshal(PluginConfig{
		NodeID:   "unprivileged-node",
		Mode:     "transparent",
		HTTPPort: freeTCPPort(t),
	})
	if err := p.Provision(p.ProvisionContext(cfgBytes)); err != nil {
		t.Fatalf("Provision failed: %v", err)
	}

	if err := p.Start(); err != nil {
		t.Fatalf("Start should downgrade gracefully instead of failing: %v", err)
	}
	defer func() { _ = p.Stop() }()

	statusRaw, err := p.Invoke(context.Background(), "get_status", nil)
	if err != nil {
		t.Fatalf("get_status failed: %v", err)
	}
	var status PluginStatus
	if err := json.Unmarshal(statusRaw, &status); err != nil {
		t.Fatalf("unmarshal get_status: %v", err)
	}
	if !status.Running {
		t.Errorf("expected Running=true after downgrade")
	}
	if status.Mode != "proxy" {
		t.Errorf("expected Mode='proxy' after downgrade, got %q", status.Mode)
	}
	if !status.NeedsElevation {
		t.Errorf("expected NeedsElevation=true")
	}
	if !strings.Contains(status.ElevationReason, "requires administrator") {
		t.Errorf("unexpected ElevationReason: %q", status.ElevationReason)
	}
}

// [SPEC-VPROXY-SIDECAR-006] 控制面 setup_privileges 动作（不拉起外部 daemon）
func TestVProxyPlugin_SPEC_VPROXY_SIDECAR_006_SetupPrivileges(t *testing.T) {
	// Verify buildSetupCommand per OS
	methodLin, cmdLin, argsLin, err := buildSetupCommand("linux", "/usr/local/bin/cosmos-star-plugin")
	if err != nil || methodLin != "pkexec" || cmdLin != "pkexec" || len(argsLin) != 2 || argsLin[1] != "--setup" {
		t.Fatalf("unexpected linux setup command: method=%s cmd=%s args=%v err=%v", methodLin, cmdLin, argsLin, err)
	}
	methodWin, _, _, errWin := buildSetupCommand("windows", `C:\cosmos-star-plugin.exe`)
	if errWin == nil || methodWin != "unsupported_in_place" {
		t.Fatalf("expected unsupported_in_place on windows, got method=%s err=%v", methodWin, errWin)
	}
	methodMac, _, _, errMac := buildSetupCommand("darwin", "/usr/local/bin/cosmos-star-plugin")
	if errMac == nil || methodMac != "unsupported_in_place" {
		t.Fatalf("expected unsupported_in_place on darwin, got method=%s err=%v", methodMac, errMac)
	}

	// Verify setup_privileges handler invokes runner only on Linux and returns unsupported_in_place on Darwin/Windows
	mockStar := starclient.NewMockClient()
	p := NewVProxyPlugin(mockStar)
	p.binaryPath = "/usr/local/bin/cosmos-star-plugin"
	called := false
	p.elevateRunner = func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		called = true
		return []byte("ok"), nil
	}

	cfgBytes, _ := json.Marshal(PluginConfig{
		NodeID:   "setup-node",
		HTTPPort: freeTCPPort(t),
	})
	if err := p.Provision(p.ProvisionContext(cfgBytes)); err != nil {
		t.Fatalf("Provision failed: %v", err)
	}

	resRaw, err := p.Invoke(context.Background(), "setup_privileges", nil)
	if err != nil {
		if !strings.Contains(err.Error(), "cannot elevate in-place") {
			t.Fatalf("unexpected setup_privileges error: %v", err)
		}
		if called {
			t.Errorf("runner should not be called on non-linux")
		}
	} else {
		var res ElevateResult
		if err := json.Unmarshal(resRaw, &res); err != nil || !res.OK || res.Method != "pkexec" {
			t.Fatalf("unexpected setup_privileges result: %s (err=%v)", string(resRaw), err)
		}
		if !called {
			t.Errorf("expected runner to be called on linux")
		}
	}
}

// TestVProxyPlugin_TransparentModeStartsListenerAndIPC verifies that when elevated=true
// in transparent mode, Start() starts the transparent proxy listener so vproxy wrapper can use it.
func TestVProxyPlugin_TransparentModeStartsListenerAndIPC(t *testing.T) {
	mockStar := starclient.NewMockClient()
	p := NewVProxyPlugin(mockStar)
	p.privCheck = func(string) (bool, string) { return true, "" }
	p.skipSelfHeal = true

	transPort := freeTCPPort(t)
	cfgBytes, _ := json.Marshal(PluginConfig{
		NodeID:    "trans-node",
		Mode:      "transparent",
		HTTPPort:  freeTCPPort(t),
		TransPort: transPort,
	})
	if err := p.Provision(p.ProvisionContext(cfgBytes)); err != nil {
		t.Fatalf("Provision failed: %v", err)
	}

	if err := p.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = p.Stop() }()

	statusRaw, err := p.Invoke(context.Background(), "get_status", nil)
	if err != nil {
		t.Fatalf("get_status failed: %v", err)
	}
	var status PluginStatus
	if err := json.Unmarshal(statusRaw, &status); err != nil {
		t.Fatalf("unmarshal get_status: %v", err)
	}
	if status.Mode != "transparent" || !status.Elevated || status.NeedsElevation {
		t.Errorf("expected transparent elevated mode, got %+v", status)
	}
	if status.TransAddr == "" {
		t.Errorf("expected non-empty TransAddr in transparent mode")
	}

	if runtime.GOOS == "linux" {
		conn, err := net.DialTimeout("tcp", status.TransAddr, time.Second)
		if err != nil {
			t.Fatalf("expected transparent listener on %s to be active: %v", status.TransAddr, err)
		}
		_ = conn.Close()
	}
}

// [SPEC-VPROXY-SIDECAR-007] 默认分配并注册高位端口，避免与系统级 8118 冲突
func TestVProxyPlugin_SPEC_VPROXY_SIDECAR_007_DefaultHighPortRegistration(t *testing.T) {
	mockStar := starclient.NewMockClient()
	p := NewVProxyPlugin(mockStar)

	// Omit HTTPPort (defaults to 0 -> OS-allocated ephemeral high port).
	cfgBytes, _ := json.Marshal(PluginConfig{
		NodeID: "highport-node",
		Rules:  []string{"FINAL,DIRECT"},
	})
	if err := p.Provision(p.ProvisionContext(cfgBytes)); err != nil {
		t.Fatalf("Provision failed: %v", err)
	}
	if p.cfg.HTTPPort != 0 {
		t.Fatalf("expected default HTTPPort=0 for ephemeral high port allocation, got %d", p.cfg.HTTPPort)
	}

	if err := p.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = p.Stop() }()

	if p.ph.HttpPort <= 1024 || p.ph.HttpPort == 8118 {
		t.Fatalf("expected allocated high port > 1024 and != 8118, got %d", p.ph.HttpPort)
	}

	epRaw, err := p.Invoke(context.Background(), "get_endpoints", nil)
	if err != nil {
		t.Fatalf("get_endpoints failed: %v", err)
	}
	var ep EndpointsResponse
	if err := json.Unmarshal(epRaw, &ep); err != nil {
		t.Fatalf("unmarshal get_endpoints: %v", err)
	}
	if !strings.HasPrefix(ep.HTTP, "http://127.0.0.1:") || strings.HasSuffix(ep.HTTP, ":8118") {
		t.Fatalf("expected registered high-port HTTP endpoint, got %q", ep.HTTP)
	}

	rawStored, _, err := mockStar.Store().Get(context.Background(), endpointStoreKey("highport-node"))
	if err != nil || len(rawStored) == 0 {
		t.Fatalf("expected store record for highport-node (len=%d, err=%v)", len(rawStored), err)
	}
	var stored ProxyEndpointRecord
	if err := json.Unmarshal(rawStored, &stored); err != nil {
		t.Fatalf("unmarshal stored record: %v", err)
	}
	if stored.HTTPProxy != ep.HTTP || stored.Status != "active" {
		t.Errorf("unexpected stored record: %+v (want HTTPProxy=%q)", stored, ep.HTTP)
	}
}

// TestVProxyPlugin_FallbackHighPortWhenConfiguredPortBusy verifies fallback to an ephemeral
// high port when an explicitly configured port is already occupied.
func TestVProxyPlugin_FallbackHighPortWhenConfiguredPortBusy(t *testing.T) {
	occupiedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to bind occupied listener: %v", err)
	}
	defer func() { _ = occupiedLn.Close() }()
	busyPort := occupiedLn.Addr().(*net.TCPAddr).Port

	mockStar := starclient.NewMockClient()
	p := NewVProxyPlugin(mockStar)
	cfgBytes, _ := json.Marshal(PluginConfig{
		NodeID:   "busyport-node",
		HTTPPort: busyPort,
		Rules:    []string{"FINAL,DIRECT"},
	})
	if err := p.Provision(p.ProvisionContext(cfgBytes)); err != nil {
		t.Fatalf("Provision failed: %v", err)
	}
	if err := p.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = p.Stop() }()

	if p.ph.HttpPort == busyPort || p.ph.HttpPort <= 1024 {
		t.Fatalf("expected fallback high port != %d and > 1024, got %d", busyPort, p.ph.HttpPort)
	}

	rawStored, _, err := mockStar.Store().Get(context.Background(), endpointStoreKey("busyport-node"))
	if err != nil || len(rawStored) == 0 {
		t.Fatalf("expected store record for busyport-node (len=%d, err=%v)", len(rawStored), err)
	}
}
