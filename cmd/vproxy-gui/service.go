package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// DefaultApiURL is the default vproxy daemon Web UI endpoint.
const DefaultApiURL = "http://127.0.0.1:38899"

// DaemonStatus represents the connectivity state between vproxy-gui and the vproxy daemon.
type DaemonStatus struct {
	Connected    bool   `json:"connected"`
	ManagedByGUI bool   `json:"managed_by_gui"`
	ApiURL       string `json:"api_url"`
	LastError    string `json:"last_error,omitempty"`
	CheckedAt    string `json:"checked_at"`
}

// VProxyService manages the connection and lifecycle of the vproxy daemon and
// exposes methods bound to the Wails v3 frontend and system tray.
type VProxyService struct {
	mu           sync.RWMutex
	apiURL       string
	managedByGUI bool
	client       *http.Client
	findBin      func() (string, error)
	runElevated  func(bin, subcmd string) error
}

// NewVProxyService creates a new VProxyService targeting apiURL (or DefaultApiURL if empty).
func NewVProxyService(apiURL string) *VProxyService {
	normalized, err := validateAndNormalizeApiURL(apiURL)
	if err != nil {
		normalized = DefaultApiURL
	}
	svc := &VProxyService{
		apiURL: normalized,
		client: &http.Client{Timeout: 5 * time.Second},
	}
	svc.findBin = findVProxyBinary
	svc.runElevated = runElevatedSubcommand
	return svc
}

func validateAndNormalizeApiURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("api url cannot be empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid api url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("unsupported scheme %q: must be http or https", u.Scheme)
	}
	if u.Host == "" {
		return "", errors.New("api url must include host")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

// GetApiURL returns the currently configured vproxy daemon Web API URL.
func (s *VProxyService) GetApiURL() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.apiURL
}

// IsManagedByGUI reports whether the daemon was started by this GUI session.
func (s *VProxyService) IsManagedByGUI() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.managedByGUI
}

// SetApiURL validates and updates the daemon Web API URL, then probes its status.
func (s *VProxyService) SetApiURL(rawURL string) (DaemonStatus, error) {
	normalized, err := validateAndNormalizeApiURL(rawURL)
	if err != nil {
		return DaemonStatus{}, err
	}
	s.mu.Lock()
	s.apiURL = normalized
	s.mu.Unlock()
	return s.GetStatus(), nil
}

// GetStatus probes the vproxy daemon's /api/config endpoint and returns the current status.
func (s *VProxyService) GetStatus() DaemonStatus {
	s.mu.RLock()
	target := s.apiURL
	managed := s.managedByGUI
	s.mu.RUnlock()

	status := DaemonStatus{
		ApiURL:       target,
		ManagedByGUI: managed,
		CheckedAt:    time.Now().UTC().Format(time.RFC3339),
	}

	req, err := http.NewRequest(http.MethodGet, target+"/api/config", nil)
	if err != nil {
		status.LastError = err.Error()
		return status
	}

	resp, err := s.client.Do(req)
	if err != nil {
		status.LastError = err.Error()
		return status
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		status.LastError = fmt.Sprintf("daemon returned HTTP %d", resp.StatusCode)
		return status
	}

	status.Connected = true
	return status
}

// StartDaemon locates the vproxy binary and runs `vproxy init` with OS-native privilege elevation.
func (s *VProxyService) StartDaemon() (DaemonStatus, error) {
	bin, err := s.findBin()
	if err != nil {
		return s.GetStatus(), err
	}
	if err := s.runElevated(bin, "init"); err != nil {
		return s.GetStatus(), err
	}
	s.mu.Lock()
	s.managedByGUI = true
	s.mu.Unlock()
	return s.GetStatus(), nil
}

// StopDaemon runs `vproxy clean` with OS-native privilege elevation and resets ManagedByGUI.
func (s *VProxyService) StopDaemon() (DaemonStatus, error) {
	bin, err := s.findBin()
	if err != nil {
		return s.GetStatus(), err
	}
	if err := s.runElevated(bin, "clean"); err != nil {
		return s.GetStatus(), err
	}
	s.mu.Lock()
	s.managedByGUI = false
	s.mu.Unlock()
	return s.GetStatus(), nil
}

// CleanupIfManaged stops and cleans up the daemon environment only if this GUI session started it.
func (s *VProxyService) CleanupIfManaged() error {
	if !s.IsManagedByGUI() {
		return nil
	}
	_, err := s.StopDaemon()
	return err
}

func vproxyBinaryName() string {
	if runtime.GOOS == "windows" {
		return "vproxy.exe"
	}
	return "vproxy"
}

func findVProxyBinary() (string, error) {
	exe, err := os.Executable()
	if err == nil {
		if p, findErr := findVProxyBinaryFrom(exe); findErr == nil {
			return p, nil
		}
	}
	if p, lookErr := exec.LookPath(vproxyBinaryName()); lookErr == nil {
		return p, nil
	}
	return "", fmt.Errorf("%s not found beside vproxy-gui or in PATH", vproxyBinaryName())
}

func findVProxyBinaryFrom(exePath string) (string, error) {
	candidate := filepath.Join(filepath.Dir(exePath), vproxyBinaryName())
	if fi, err := os.Stat(candidate); err == nil && !fi.IsDir() {
		return candidate, nil
	}
	return "", fmt.Errorf("%s not found next to %s", vproxyBinaryName(), exePath)
}

func buildElevatedCommand(goos, bin, subcmd string) (string, []string, error) {
	switch goos {
	case "linux":
		return "pkexec", []string{bin, subcmd}, nil
	case "darwin":
		script := fmt.Sprintf("do shell script %q with administrator privileges", bin+" "+subcmd)
		return "osascript", []string{"-e", script}, nil
	case "windows":
		psCmd := fmt.Sprintf("Start-Process -FilePath '%s' -ArgumentList '%s' -Verb RunAs -WindowStyle Hidden -Wait", bin, subcmd)
		return "powershell", []string{"-NoProfile", "-Command", psCmd}, nil
	default:
		return "", nil, fmt.Errorf("unsupported OS for elevation: %s", goos)
	}
}

func runElevatedSubcommand(bin, subcmd string) error {
	if os.Geteuid() == 0 {
		out, err := exec.Command(bin, subcmd).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s %s failed: %w (%s)", bin, subcmd, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	cmdName, args, err := buildElevatedCommand(runtime.GOOS, bin, subcmd)
	if err != nil {
		return err
	}
	out, err := exec.Command(cmdName, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s failed: %w (%s)", cmdName, subcmd, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// APIProxyMiddleware handles /_gui/* desktop control endpoints, forwards /api/*
// requests to the configured vproxy daemon, and delegates all other paths to next.
func (s *VProxyService) APIProxyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_gui/status":
			writeJSON(w, http.StatusOK, s.GetStatus())
			return
		case "/_gui/start":
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			st, err := s.StartDaemon()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{
					"error":  err.Error(),
					"status": st,
				})
				return
			}
			writeJSON(w, http.StatusOK, st)
			return
		case "/_gui/stop":
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			st, err := s.StopDaemon()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{
					"error":  err.Error(),
					"status": st,
				})
				return
			}
			writeJSON(w, http.StatusOK, st)
			return
		}

		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}

		targetRaw := s.GetApiURL()
		targetURL, err := url.Parse(targetRaw)
		if err != nil {
			writeProxyError(w, targetRaw, err)
			return
		}

		proxy := httputil.NewSingleHostReverseProxy(targetURL)
		proxy.Transport = s.client.Transport
		proxy.ErrorHandler = func(rw http.ResponseWriter, _ *http.Request, proxyErr error) {
			writeProxyError(rw, targetRaw, proxyErr)
		}
		proxy.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeProxyError(w http.ResponseWriter, apiURL string, err error) {
	writeJSON(w, http.StatusBadGateway, map[string]string{
		"error":   err.Error(),
		"api_url": apiURL,
	})
}
