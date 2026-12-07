package internal

import (
	"strings"
	"testing"
)

func envToMap(env []string) map[string]string {
	m := make(map[string]string, len(env))
	for _, entry := range env {
		if k, v, ok := strings.Cut(entry, "="); ok {
			m[k] = v
		}
	}
	return m
}

func TestBuildGitEnv_WindowsPathAndVars(t *testing.T) {
	base := []string{"PATH=/usr/bin", "http_proxy=http://stale:1234"}
	got := BuildGitEnv(base, "http://127.0.0.1:8888", "socks5://127.0.0.1:1080", `C:\Program Files\vproxy\vproxy.exe`)
	m := envToMap(got)

	if m["http_proxy"] != "http://127.0.0.1:8888" || m["HTTPS_PROXY"] != "http://127.0.0.1:8888" {
		t.Fatalf("unexpected http_proxy/HTTPS_PROXY: %v", m)
	}
	if m["all_proxy"] != "socks5://127.0.0.1:1080" || m["ALL_PROXY"] != "socks5://127.0.0.1:1080" {
		t.Fatalf("unexpected all_proxy/ALL_PROXY: %v", m)
	}
	if m["VPROXY_HTTP_ADDR"] != "http://127.0.0.1:8888" {
		t.Fatalf("unexpected VPROXY_HTTP_ADDR: %q", m["VPROXY_HTTP_ADDR"])
	}
	if m["VPROXY_WRAPPER"] != "1" {
		t.Fatalf("expected VPROXY_WRAPPER=1, got %q", m["VPROXY_WRAPPER"])
	}

	wantSSH := `ssh -o ProxyCommand='"C:/Program Files/vproxy/vproxy.exe" connect %h %p'`
	if m["GIT_SSH_COMMAND"] != wantSSH {
		t.Fatalf("GIT_SSH_COMMAND mismatch:\n got: %s\nwant: %s", m["GIT_SSH_COMMAND"], wantSSH)
	}
}

func TestBuildGitEnv_PreservesExistingGitSSHAndSkipsEmptySocks(t *testing.T) {
	base := []string{"GIT_SSH_COMMAND=ssh -i ~/.ssh/custom"}
	got := BuildGitEnv(base, "http://127.0.0.1:8118", "", "/usr/local/bin/vproxy")
	m := envToMap(got)

	if m["GIT_SSH_COMMAND"] != "ssh -i ~/.ssh/custom" {
		t.Fatalf("expected existing GIT_SSH_COMMAND to be preserved, got %q", m["GIT_SSH_COMMAND"])
	}
	if _, ok := m["all_proxy"]; ok {
		t.Fatalf("expected no all_proxy when socksProxy is empty, got %q", m["all_proxy"])
	}
	if _, ok := m["ALL_PROXY"]; ok {
		t.Fatalf("expected no ALL_PROXY when socksProxy is empty, got %q", m["ALL_PROXY"])
	}
}

func TestBuildGitEnv_SingleQuoteEscape(t *testing.T) {
	got := BuildGitEnv(nil, "http://127.0.0.1:8118", "", `/home/o'brien/vproxy`)
	m := envToMap(got)
	want := `ssh -o ProxyCommand='"/home/o'\''brien/vproxy" connect %h %p'`
	if m["GIT_SSH_COMMAND"] != want {
		t.Fatalf("single quote escape mismatch:\n got: %s\nwant: %s", m["GIT_SSH_COMMAND"], want)
	}
}

func TestNormalizeCommandName(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"git", "git"},
		{`C:\Program Files\Git\cmd\git.exe`, "git"},
		{"/usr/bin/GIT.EXE", "git"},
		{"curl.exe", "curl"},
		{"agy", "agy"},
	}
	for _, tc := range cases {
		if got := normalizeCommandName(tc.in); got != tc.want {
			t.Errorf("normalizeCommandName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestBuildSSHArgs(t *testing.T) {
	args := BuildSSHArgs([]string{"cloudcone"}, `C:\Program Files\vproxy\vproxy.exe`)
	if len(args) != 3 || args[0] != "-o" || args[1] != `ProxyCommand="C:/Program Files/vproxy/vproxy.exe" connect %h %p` || args[2] != "cloudcone" {
		t.Fatalf("unexpected BuildSSHArgs output: %#v", args)
	}

	// Preserve user-supplied ProxyCommand or -J
	custom1 := []string{"-o", "ProxyCommand=nc %h %p", "cloudcone"}
	if got := BuildSSHArgs(custom1, "/usr/bin/vproxy"); len(got) != 3 || got[1] != "ProxyCommand=nc %h %p" {
		t.Fatalf("expected custom ProxyCommand preserved, got %#v", got)
	}
	custom2 := []string{"-J", "bastion", "cloudcone"}
	if got := BuildSSHArgs(custom2, "/usr/bin/vproxy"); len(got) != 3 || got[0] != "-J" {
		t.Fatalf("expected -J preserved, got %#v", got)
	}
}
