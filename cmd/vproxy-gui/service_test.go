package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVProxyService_DefaultAndSetApiURL(t *testing.T) {
	svc := NewVProxyService("")
	if got := svc.GetApiURL(); got != DefaultApiURL {
		t.Fatalf("expected default ApiURL %q, got %q", DefaultApiURL, got)
	}

	invalid := []string{"", "   ", "ftp://127.0.0.1:9090", "127.0.0.1:9090", "http://"}
	for _, raw := range invalid {
		if _, err := svc.SetApiURL(raw); err == nil {
			t.Fatalf("expected error for invalid URL %q, got nil", raw)
		}
		if got := svc.GetApiURL(); got != DefaultApiURL {
			t.Fatalf("invalid URL %q mutated ApiURL to %q", raw, got)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	st, err := svc.SetApiURL(srv.URL + "/")
	if err != nil {
		t.Fatalf("unexpected error for valid URL: %v", err)
	}
	if svc.GetApiURL() != srv.URL {
		t.Fatalf("expected normalized URL %q, got %q", srv.URL, svc.GetApiURL())
	}
	if !st.Connected {
		t.Fatalf("expected Connected=true, got false (err=%s)", st.LastError)
	}
}

func TestVProxyService_GetStatus_ConnectedAndUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/config" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"web_port":9090}`))
	}))
	srvURL := srv.URL

	svc := NewVProxyService(srvURL)
	st := svc.GetStatus()
	if !st.Connected || st.LastError != "" {
		t.Fatalf("expected connected status, got %+v", st)
	}

	srv.Close()
	stDown := svc.GetStatus()
	if stDown.Connected {
		t.Fatalf("expected disconnected status after server close, got %+v", stDown)
	}
	if stDown.LastError == "" {
		t.Fatalf("expected non-empty LastError when daemon unreachable")
	}
}

func TestAssetProxyMiddleware_ForwardsAPI(t *testing.T) {
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/traces":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"id":"t1","method":"GET"}]`))
		case "/api/config":
			if r.Method == http.MethodPost {
				body, _ := io.ReadAll(r.Body)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(body)
				return
			}
			w.WriteHeader(http.StatusMethodNotAllowed)
		default:
			http.NotFound(w, r)
		}
	}))
	defer daemon.Close()

	svc := NewVProxyService(daemon.URL)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("static-fallback:" + r.URL.Path))
	})
	handler := svc.APIProxyMiddleware(next)

	// 1. GET /api/traces
	req := httptest.NewRequest(http.MethodGet, "/api/traces", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"t1"`) {
		t.Fatalf("unexpected /api/traces response: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. POST /api/config
	reqPost := httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(`{"web_port":9091}`))
	reqPost.Header.Set("Content-Type", "application/json")
	recPost := httptest.NewRecorder()
	handler.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusOK || recPost.Body.String() != `{"web_port":9091}` {
		t.Fatalf("unexpected POST /api/config response: code=%d body=%s", recPost.Code, recPost.Body.String())
	}

	// 3. Non-/api/ falls through to static handler
	reqStatic := httptest.NewRequest(http.MethodGet, "/index.html", nil)
	recStatic := httptest.NewRecorder()
	handler.ServeHTTP(recStatic, reqStatic)
	if recStatic.Code != http.StatusOK || recStatic.Body.String() != "static-fallback:/index.html" {
		t.Fatalf("unexpected static fallthrough: code=%d body=%s", recStatic.Code, recStatic.Body.String())
	}
}

func TestAssetProxyMiddleware_DaemonDownReturns502(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := srv.URL
	srv.Close()

	svc := NewVProxyService(closedURL)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("next handler should not be called for /api/*")
	})
	handler := svc.APIProxyMiddleware(next)

	req := httptest.NewRequest(http.MethodGet, "/api/traces", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway, got %d", rec.Code)
	}
	var payload map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("expected JSON error body, got %q: %v", rec.Body.String(), err)
	}
	if payload["error"] == "" || payload["api_url"] != closedURL {
		t.Fatalf("unexpected 502 payload: %+v", payload)
	}
}

func TestBuildElevatedCommand(t *testing.T) {
	cases := []struct {
		goos     string
		bin      string
		subcmd   string
		wantBin  string
		wantPart string
	}{
		{"linux", "/usr/local/bin/vproxy", "init", "pkexec", "/usr/local/bin/vproxy"},
		{"darwin", "/opt/homebrew/bin/vproxy", "clean", "osascript", "with administrator privileges"},
		{"windows", `C:\vproxy\vproxy.exe`, "init", "powershell", "-Verb RunAs"},
	}
	for _, tc := range cases {
		cmdName, args, err := buildElevatedCommand(tc.goos, tc.bin, tc.subcmd)
		if err != nil {
			t.Fatalf("buildElevatedCommand(%s) unexpected error: %v", tc.goos, err)
		}
		if cmdName != tc.wantBin {
			t.Fatalf("buildElevatedCommand(%s) cmd = %q, want %q", tc.goos, cmdName, tc.wantBin)
		}
		joined := strings.Join(args, " ")
		if !strings.Contains(joined, tc.wantPart) || !strings.Contains(joined, tc.subcmd) {
			t.Fatalf("buildElevatedCommand(%s) args = %q, missing %q or %q", tc.goos, joined, tc.wantPart, tc.subcmd)
		}
	}
}

func TestFindVProxyBinary_SiblingAndMissing(t *testing.T) {
	tmpDir := t.TempDir()
	fakeExe := filepath.Join(tmpDir, "vproxy-gui")
	fakeVproxy := filepath.Join(tmpDir, vproxyBinaryName())
	if err := os.WriteFile(fakeVproxy, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	got, err := findVProxyBinaryFrom(fakeExe)
	if err != nil {
		t.Fatalf("expected sibling vproxy binary, got error: %v", err)
	}
	if got != fakeVproxy {
		t.Fatalf("expected %q, got %q", fakeVproxy, got)
	}
}

func TestVProxyService_StartStopAndAutoCleanup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	var calls []string
	svc := NewVProxyService(srv.URL)
	svc.findBin = func() (string, error) { return "/usr/local/bin/vproxy", nil }
	svc.runElevated = func(bin, subcmd string) error {
		calls = append(calls, bin+" "+subcmd)
		return nil
	}

	// StartDaemon marks ManagedByGUI=true
	st, err := svc.StartDaemon()
	if err != nil {
		t.Fatalf("StartDaemon failed: %v", err)
	}
	if !st.ManagedByGUI || !st.Connected {
		t.Fatalf("expected ManagedByGUI=true and Connected=true, got %+v", st)
	}

	// CleanupIfManaged executes clean and resets ManagedByGUI
	if err := svc.CleanupIfManaged(); err != nil {
		t.Fatalf("CleanupIfManaged failed: %v", err)
	}
	if svc.IsManagedByGUI() {
		t.Fatalf("expected ManagedByGUI=false after cleanup")
	}
	// Second CleanupIfManaged is a no-op
	if err := svc.CleanupIfManaged(); err != nil {
		t.Fatalf("second CleanupIfManaged failed: %v", err)
	}
	if len(calls) != 2 || calls[0] != "/usr/local/bin/vproxy init" || calls[1] != "/usr/local/bin/vproxy clean" {
		t.Fatalf("unexpected elevated calls: %v", calls)
	}

	// Failure in runElevated propagates error and does not set ManagedByGUI
	svc.runElevated = func(bin, subcmd string) error {
		return errors.New("user cancelled")
	}
	if _, err := svc.StartDaemon(); err == nil {
		t.Fatalf("expected error when elevation is cancelled")
	}
	if svc.IsManagedByGUI() {
		t.Fatalf("expected ManagedByGUI=false when StartDaemon fails")
	}
}

func TestAssetProxyMiddleware_GuiControlEndpoints(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	svc := NewVProxyService(srv.URL)
	svc.findBin = func() (string, error) { return "/usr/local/bin/vproxy", nil }
	svc.runElevated = func(bin, subcmd string) error { return nil }

	handler := svc.APIProxyMiddleware(http.NotFoundHandler())

	// GET /_gui/status
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_gui/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /_gui/status, got %d", rec.Code)
	}

	// POST /_gui/start
	recStart := httptest.NewRecorder()
	handler.ServeHTTP(recStart, httptest.NewRequest(http.MethodPost, "/_gui/start", nil))
	if recStart.Code != http.StatusOK {
		t.Fatalf("expected 200 on /_gui/start, got %d: %s", recStart.Code, recStart.Body.String())
	}
	var st DaemonStatus
	if err := json.Unmarshal(recStart.Body.Bytes(), &st); err != nil || !st.ManagedByGUI {
		t.Fatalf("expected ManagedByGUI=true after /_gui/start, got %+v (err=%v)", st, err)
	}

	// POST /_gui/stop
	recStop := httptest.NewRecorder()
	handler.ServeHTTP(recStop, httptest.NewRequest(http.MethodPost, "/_gui/stop", nil))
	if recStop.Code != http.StatusOK {
		t.Fatalf("expected 200 on /_gui/stop, got %d: %s", recStop.Code, recStop.Body.String())
	}
	if err := json.Unmarshal(recStop.Body.Bytes(), &st); err != nil || st.ManagedByGUI {
		t.Fatalf("expected ManagedByGUI=false after /_gui/stop, got %+v (err=%v)", st, err)
	}
}
