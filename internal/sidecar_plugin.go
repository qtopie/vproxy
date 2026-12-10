package internal

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/qtopie/cosmos-plugin-sdk/pluginsdk"
	"github.com/qtopie/cosmos-plugin-sdk/starclient"
	"github.com/qtopie/vproxy/internal/ipc"
	"github.com/qtopie/vproxy/proxy/iptables"
	"github.com/qtopie/vproxy/proxy/tproxy"
)

const (
	SidecarPluginID   = "rw.qtopie.cosmos.vproxy"
	SidecarPluginName = "VProxy Network Proxy"

	TopicProxyRegistered   = "cluster.proxy.registered"
	TopicProxyUnregistered = "cluster.proxy.unregistered"
)

// PluginConfig defines configuration for the vproxy cosmos-star sidecar plugin.
type PluginConfig struct {
	ConfigPath    string   `json:"config_path,omitempty"`
	Mode          string   `json:"mode,omitempty"` // "proxy" (default) | "transparent"
	HTTPPort      int      `json:"http_port,omitempty"`
	SocksPort     int      `json:"socks_port,omitempty"`
	TransPort     int      `json:"trans_port,omitempty"`
	AdvertiseHost string   `json:"advertise_host,omitempty"`
	NodeID        string   `json:"node_id,omitempty"`
	Upstreams     []string `json:"upstreams,omitempty"`
	Rules         []string `json:"rules,omitempty"`
}

// ProxyEndpointRecord represents the dynamically registered proxy endpoint in the cosmos-star cluster.
type ProxyEndpointRecord struct {
	PluginID   string `json:"plugin_id"`
	NodeID     string `json:"node_id"`
	HTTPProxy  string `json:"http_proxy,omitempty"`
	SocksProxy string `json:"socks_proxy,omitempty"`
	Status     string `json:"status"`
	UpdatedAt  int64  `json:"updated_at"`
}

// PluginStatus represents the runtime status returned by get_status.
type PluginStatus struct {
	Running         bool   `json:"running"`
	HTTPAddr        string `json:"http_addr,omitempty"`
	SocksAddr       string `json:"socks_addr,omitempty"`
	TransAddr       string `json:"trans_addr,omitempty"`
	AdvertiseHost   string `json:"advertise_host,omitempty"`
	NodeID          string `json:"node_id"`
	Registered      bool   `json:"registered"`
	Mode            string `json:"mode"`
	Elevated        bool   `json:"elevated"`
	NeedsElevation  bool   `json:"needs_elevation"`
	ElevationReason string `json:"elevation_reason,omitempty"`
}

// EndpointsResponse represents the proxy endpoints returned by get_endpoints.
type EndpointsResponse struct {
	HTTP   string `json:"http,omitempty"`
	SOCKS5 string `json:"socks5,omitempty"`
}

// VProxyPlugin implements a headless (no-UI) cosmos-star Sidecar plugin for vproxy.
type VProxyPlugin struct {
	pluginsdk.BasePlugin

	mu              sync.RWMutex
	cfg             PluginConfig
	star            starclient.Client
	app             *App
	sm              *ServerManager
	ph              *ProxyHandler
	running         bool
	registered      bool
	httpAddr        string
	socksAddr       string
	transAddr       string
	advHost         string
	nodeID          string
	effectiveMode   string
	elevated        bool
	needsElevation  bool
	elevationReason string
	privCheck       func(goos string) (bool, string)
	elevateRunner   ElevateRunner
	binaryPath      string
	skipSelfHeal    bool
}

// NewVProxyPlugin creates a new VProxyPlugin. An optional starclient.Client may be
// supplied (primarily for testing); otherwise pluginsdk.Star() is used.
func NewVProxyPlugin(client ...starclient.Client) *VProxyPlugin {
	var sc starclient.Client
	if len(client) > 0 && client[0] != nil {
		sc = client[0]
	} else {
		sc = pluginsdk.Star()
	}
	return &VProxyPlugin{
		BasePlugin:    pluginsdk.NewBase(SidecarPluginID, SidecarPluginName, GetVersion(), pluginsdk.TypeSidecar),
		star:          sc,
		effectiveMode: "proxy",
		privCheck:     defaultPrivilegeCheck,
		elevateRunner: defaultElevateRunner,
	}
}

// Capabilities declares only lifecycle capability (no UI).
func (p *VProxyPlugin) Capabilities() []string {
	return []string{"lifecycle"}
}

// Provision loads plugin configuration and registers control-plane Invoke handlers.
func (p *VProxyPlugin) Provision(ctx pluginsdk.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.cfg = PluginConfig{}
	if err := ctx.LoadConfig(&p.cfg); err != nil {
		return err
	}
	if p.cfg.TransPort == 0 {
		p.cfg.TransPort = 10080
	}
	if p.cfg.Mode == "" {
		p.cfg.Mode = "proxy"
	}
	p.effectiveMode = p.cfg.Mode
	if p.cfg.NodeID == "" {
		host, _ := os.Hostname()
		if host == "" {
			host = "unknown"
		}
		p.cfg.NodeID = host
	}
	p.nodeID = p.cfg.NodeID

	ctx.HandleInvoke("get_status", "查询 vproxy Sidecar 运行状态与集群注册状态", p.handleGetStatus)
	ctx.HandleInvoke("get_endpoints", "获取 vproxy 对外提供的 HTTP/SOCKS5 代理端点", p.handleGetEndpoints)
	ctx.HandleInvoke("setup_privileges", "在 Linux 上授予插件透明代理所需 capabilities 与 cgroup 权限（不启动外部 daemon）", p.handleSetupPrivileges)

	return nil
}

// Start starts the local vproxy HTTP/SOCKS5 listeners and registers endpoints to the cluster.
func (p *VProxyPlugin) Start() error {
	p.mu.Lock()
	if p.running {
		p.mu.Unlock()
		return nil
	}

	var baseCfg *Config
	var resolvedPath string
	if p.cfg.ConfigPath != "" {
		loaded, finalPath, err := LoadConfig(p.cfg.ConfigPath)
		if err != nil {
			p.mu.Unlock()
			return fmt.Errorf("vproxy plugin: load config %s: %w", p.cfg.ConfigPath, err)
		}
		baseCfg = loaded
		resolvedPath = finalPath
	} else {
		baseCfg = &Config{
			Upstreams: append([]string(nil), p.cfg.Upstreams...),
			Rules:     append([]string(nil), p.cfg.Rules...),
		}
		if len(baseCfg.Rules) == 0 {
			baseCfg.Rules = []string{"FINAL,DIRECT"}
		}
	}
	if len(p.cfg.Upstreams) > 0 {
		baseCfg.Upstreams = append([]string(nil), p.cfg.Upstreams...)
	}
	if len(p.cfg.Rules) > 0 {
		baseCfg.Rules = append([]string(nil), p.cfg.Rules...)
	}

	app := &App{
		Config:     baseCfg,
		ConfigPath: resolvedPath,
		LocalHTTP:  p.cfg.HTTPPort,
		LocalSocks: p.cfg.SocksPort,
		LocalTrans: p.cfg.TransPort,
	}
	sm, ph := app.setupServices()
	app.ph = ph
	if sm.testInterval <= 0 {
		sm.testInterval = 30 * time.Second
	}
	sm.Start()

	if err := ph.StartSocks(); err != nil {
		sm.Stop()
		p.mu.Unlock()
		return fmt.Errorf("vproxy plugin: start socks: %w", err)
	}
	if err := ph.StartHTTP(); err != nil {
		ph.Stop()
		sm.Stop()
		p.mu.Unlock()
		return fmt.Errorf("vproxy plugin: start http: %w", err)
	}

	// Privilege preflight for transparent mode (non-blocking downgrade to proxy mode)
	effectiveMode := p.cfg.Mode
	if effectiveMode == "" {
		effectiveMode = "proxy"
	}
	elevated, reason := p.privCheck(runtime.GOOS)
	needsElevation := false
	elevationReason := ""
	transAddr := ""
	if effectiveMode == "transparent" && !elevated {
		effectiveMode = "proxy"
		needsElevation = true
		elevationReason = reason
		Errorf("vproxy plugin: %s; downgrading to standard proxy mode", reason)
	} else if effectiveMode == "transparent" && elevated {
		if srv, err := ipc.StartServer(app.SelfHeal); err == nil {
			srv.SetVersion(GetVersion())
			app.ipcServer = srv
		} else {
			Errorf("vproxy plugin: failed to start IPC server (non-fatal): %v", err)
		}
		if err := ph.StartTransparent(); err != nil {
			effectiveMode = "proxy"
			elevationReason = fmt.Sprintf("start transparent failed: %v", err)
			Errorf("vproxy plugin: %s; downgrading to standard proxy mode", elevationReason)
		} else {
			if !p.skipSelfHeal {
				if err := app.SelfHeal(); err != nil {
					Errorf("vproxy plugin: transparent SelfHeal failed (non-fatal): %v", err)
				}
			}
			if ph.TransPort > 0 {
				transAddr = fmt.Sprintf("127.0.0.1:%d", ph.TransPort)
			}
		}
	}

	advHost := resolveAdvertiseHost(p.cfg.AdvertiseHost)
	var selfPorts []int
	if ph.SocksPort > 0 {
		selfPorts = append(selfPorts, ph.SocksPort)
	}
	if ph.HttpPort > 0 {
		selfPorts = append(selfPorts, ph.HttpPort)
	}
	if ph.TransPort > 0 {
		selfPorts = append(selfPorts, ph.TransPort)
	}
	sm.SetSelfPorts(selfPorts)

	p.app = app
	p.sm = sm
	p.ph = ph
	p.advHost = advHost
	p.transAddr = transAddr
	p.effectiveMode = effectiveMode
	p.elevated = elevated
	p.needsElevation = needsElevation
	p.elevationReason = elevationReason
	if ph.HttpPort > 0 {
		p.httpAddr = fmt.Sprintf("http://%s:%d", advHost, ph.HttpPort)
	} else {
		p.httpAddr = ""
	}
	if ph.SocksPort > 0 {
		p.socksAddr = fmt.Sprintf("socks5://%s:%d", advHost, ph.SocksPort)
	} else {
		p.socksAddr = ""
	}
	p.running = true

	record := ProxyEndpointRecord{
		PluginID:   SidecarPluginID,
		NodeID:     p.nodeID,
		HTTPProxy:  p.httpAddr,
		SocksProxy: p.socksAddr,
		Status:     "active",
		UpdatedAt:  time.Now().Unix(),
	}
	sc := p.star
	p.mu.Unlock()

	// Non-blocking best-effort cluster registration
	if sc != nil {
		regCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := registerToCluster(regCtx, sc, record)
		cancel()
		if err != nil {
			Errorf("vproxy plugin: cluster registration failed (non-fatal): %v", err)
		} else {
			p.mu.Lock()
			if p.running {
				p.registered = true
			}
			p.mu.Unlock()
		}
	}

	return nil
}

// Stop stops the proxy listeners and unregisters endpoints from the cluster.
func (p *VProxyPlugin) Stop() error {
	p.mu.Lock()
	if !p.running {
		p.mu.Unlock()
		return nil
	}

	app := p.app
	ph := p.ph
	sm := p.sm
	sc := p.star
	wasTransparent := p.effectiveMode == "transparent"
	record := ProxyEndpointRecord{
		PluginID:   SidecarPluginID,
		NodeID:     p.nodeID,
		HTTPProxy:  p.httpAddr,
		SocksProxy: p.socksAddr,
		Status:     "stopped",
		UpdatedAt:  time.Now().Unix(),
	}
	wasRegistered := p.registered

	p.running = false
	p.registered = false
	p.ph = nil
	p.sm = nil
	p.app = nil
	p.httpAddr = ""
	p.socksAddr = ""
	p.transAddr = ""
	p.mu.Unlock()

	if sc != nil && wasRegistered {
		unregCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := unregisterFromCluster(unregCtx, sc, record); err != nil {
			Errorf("vproxy plugin: cluster unregistration failed (non-fatal): %v", err)
		}
		cancel()
	}

	if app != nil {
		if app.ebpfResult != nil {
			app.ebpfResult.Unload()
		} else if wasTransparent && app.Config != nil && app.Config.EnableEbpf != nil && *app.Config.EnableEbpf && runtime.GOOS == "linux" {
			iptables.CleanupRules()
		}
		if app.ipcServer != nil {
			app.ipcServer.Stop()
		}
		if wasTransparent && (runtime.GOOS == "darwin" || runtime.GOOS == "windows") && !p.skipSelfHeal {
			tproxy.Cleanup()
		}
	}
	if ph != nil {
		ph.Stop()
	}
	if sm != nil {
		sm.Stop()
	}
	return nil
}

// Destroy ensures Stop is called idempotently.
func (p *VProxyPlugin) Destroy(_ context.Context) error {
	return p.Stop()
}

func (p *VProxyPlugin) handleGetStatus(_ context.Context, _ json.RawMessage) (PluginStatus, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return PluginStatus{
		Running:         p.running,
		HTTPAddr:        p.httpAddr,
		SocksAddr:       p.socksAddr,
		TransAddr:       p.transAddr,
		AdvertiseHost:   p.advHost,
		NodeID:          p.nodeID,
		Registered:      p.registered,
		Mode:            p.effectiveMode,
		Elevated:        p.elevated,
		NeedsElevation:  p.needsElevation,
		ElevationReason: p.elevationReason,
	}, nil
}

func (p *VProxyPlugin) handleSetupPrivileges(ctx context.Context, _ json.RawMessage) (ElevateResult, error) {
	p.mu.RLock()
	runner := p.elevateRunner
	bin := p.binaryPath
	p.mu.RUnlock()

	if bin == "" {
		resolved, err := resolveSelfBinary()
		if err != nil {
			return ElevateResult{OK: false, Message: err.Error()}, err
		}
		bin = resolved
	}
	if runner == nil {
		runner = defaultElevateRunner
	}

	method, cmdName, cmdArgs, err := buildSetupCommand(runtime.GOOS, bin)
	if err != nil {
		return ElevateResult{OK: false, Method: method, Message: err.Error()}, err
	}

	out, runErr := runner(ctx, cmdName, cmdArgs...)
	msg := strings.TrimSpace(string(out))
	if runErr != nil {
		if msg == "" {
			msg = runErr.Error()
		}
		return ElevateResult{OK: false, Method: method, Message: msg}, fmt.Errorf("%s setup failed: %w (%s)", method, runErr, msg)
	}
	if msg == "" {
		msg = fmt.Sprintf("vproxy privilege setup completed via %s", method)
	}
	return ElevateResult{OK: true, Method: method, Message: msg}, nil
}

func (p *VProxyPlugin) handleGetEndpoints(_ context.Context, _ json.RawMessage) (EndpointsResponse, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return EndpointsResponse{
		HTTP:   p.httpAddr,
		SOCKS5: p.socksAddr,
	}, nil
}

func endpointStoreKey(nodeID string) string {
	return "vproxy.endpoint." + nodeID
}

func registerToCluster(ctx context.Context, sc starclient.Client, rec ProxyEndpointRecord) error {
	payload, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := sc.Store().Set(ctx, endpointStoreKey(rec.NodeID), payload); err != nil {
		return err
	}
	return sc.Events().Publish(ctx, TopicProxyRegistered, rec)
}

func unregisterFromCluster(ctx context.Context, sc starclient.Client, rec ProxyEndpointRecord) error {
	var firstErr error
	if err := sc.Store().Delete(ctx, endpointStoreKey(rec.NodeID)); err != nil {
		firstErr = err
	}
	if err := sc.Events().Publish(ctx, TopicProxyUnregistered, rec); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func resolveAdvertiseHost(configured string) string {
	if configured != "" && configured != "0.0.0.0" {
		return configured
	}
	if configured == "0.0.0.0" {
		if ip := detectLANIP(); ip != "" {
			return ip
		}
	}
	return "127.0.0.1"
}

func detectLANIP() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP != nil {
				if ip4 := ipNet.IP.To4(); ip4 != nil && !ip4.IsLoopback() {
					return ip4.String()
				}
			}
		}
	}
	return ""
}
