package main

import (
	"bytes"
	"reflect"
	"testing"
)

func TestCLI_FlagPlacementEquivalence(t *testing.T) {
	cases := [][]string{
		{"-v", "--config", "/etc/vproxy/config.json", "start", "--socks", "1080", "--http", "8888", "--trans", "10081", "--tun"},
		{"start", "-v", "--config", "/etc/vproxy/config.json", "--socks", "1080", "--http", "8888", "--trans", "10081", "--tun"},
		{"start", "-c", "/etc/vproxy/config.json", "-v", "--socks=1080", "--http=8888", "--trans=10081", "--tun"},
	}

	for _, args := range cases {
		var gotSubcmd string
		var gotOpts cliOptions

		deps := cliDeps{
			start: func(opts *cliOptions) error {
				gotSubcmd = "start"
				gotOpts = *opts
				return nil
			},
		}

		var stderr bytes.Buffer
		if err := executeCLI(args, deps, &bytes.Buffer{}, &stderr); err != nil {
			t.Fatalf("args %v failed unexpectedly: %v (stderr: %s)", args, err, stderr.String())
		}
		if gotSubcmd != "start" {
			t.Fatalf("args %v: expected subcommand start, got %q", args, gotSubcmd)
		}
		if gotOpts.configPath != "/etc/vproxy/config.json" ||
			!gotOpts.verbose ||
			gotOpts.localSocks != 1080 ||
			gotOpts.httpAddr != "8888" ||
			gotOpts.localTrans != 10081 ||
			!gotOpts.useTun {
			t.Fatalf("args %v: unexpected opts %+v", args, gotOpts)
		}
	}
}

func TestCLI_LegacySingleDashNormalization(t *testing.T) {
	var gotOpts cliOptions
	var gotInit bool
	deps := cliDeps{
		initCmd: func(opts *cliOptions) error {
			gotInit = true
			gotOpts = *opts
			return nil
		},
	}

	args := []string{"-c", "custom.json", "-tun", "-http", "8888", "-socks", "1080", "-trans", "10090", "init"}
	var stderr bytes.Buffer
	if err := executeCLI(args, deps, &bytes.Buffer{}, &stderr); err != nil {
		t.Fatalf("legacy flags failed: %v (stderr: %s)", err, stderr.String())
	}
	if !gotInit {
		t.Fatal("expected init handler to be called")
	}
	if gotOpts.configPath != "custom.json" || !gotOpts.useTun || gotOpts.httpAddr != "8888" || gotOpts.localSocks != 1080 || gotOpts.localTrans != 10090 {
		t.Fatalf("unexpected opts: %+v", gotOpts)
	}

	// Legacy -version flag
	var versionCalled bool
	depsVersion := cliDeps{
		version: func() { versionCalled = true },
	}
	if err := executeCLI([]string{"-version"}, depsVersion, &bytes.Buffer{}, &stderr); err != nil {
		t.Fatalf("-version failed: %v", err)
	}
	if !versionCalled {
		t.Fatal("expected -version to invoke version handler")
	}
}

func TestCLI_ConnectUnifiedHTTPFlag(t *testing.T) {
	t.Setenv("VPROXY_HTTP_ADDR", "127.0.0.1:9000")

	type call struct {
		host, port, proxyAddr string
	}
	var got call
	deps := cliDeps{
		connect: func(host, port, proxyAddr string) error {
			got = call{host, port, proxyAddr}
			return nil
		},
	}

	// 1. After subcommand
	if err := executeCLI([]string{"connect", "--http", "8888", "github.com", "22"}, deps, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("connect --http after subcommand failed: %v", err)
	}
	if got != (call{"github.com", "22", "127.0.0.1:8888"}) {
		t.Fatalf("unexpected connect result: %+v", got)
	}

	// 2. Before subcommand
	if err := executeCLI([]string{"--http", "127.0.0.1:8888", "connect", "gitlab.com", "2222"}, deps, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("connect --http before subcommand failed: %v", err)
	}
	if got != (call{"gitlab.com", "2222", "127.0.0.1:8888"}) {
		t.Fatalf("unexpected connect result: %+v", got)
	}

	// 3. Fallback to VPROXY_HTTP_ADDR when --http not passed
	if err := executeCLI([]string{"connect", "github.com", "22"}, deps, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("connect env fallback failed: %v", err)
	}
	if got != (call{"github.com", "22", "127.0.0.1:9000"}) {
		t.Fatalf("unexpected connect env fallback result: %+v", got)
	}
}

func TestCLI_WrapperIsolationAndDoubleDash(t *testing.T) {
	var gotOpts cliOptions
	var gotWrapperArgs []string
	deps := cliDeps{
		wrapper: func(opts *cliOptions, args []string) error {
			gotOpts = *opts
			gotWrapperArgs = append([]string(nil), args...)
			return nil
		},
	}

	// 1. Wrapper with its own -v, -c, -http flags
	args := []string{"-v", "curl", "-v", "-c", "cookie.txt", "-http", "ignored", "https://example.com"}
	if err := executeCLI(args, deps, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("wrapper failed: %v", err)
	}
	if !gotOpts.verbose {
		t.Fatal("expected vproxy verbose=true")
	}
	want := []string{"curl", "-v", "-c", "cookie.txt", "-http", "ignored", "https://example.com"}
	if !reflect.DeepEqual(gotWrapperArgs, want) {
		t.Fatalf("wrapper args mismatch: got %v, want %v", gotWrapperArgs, want)
	}

	// 2. Double-dash escape for command colliding with built-in subcommand
	gotOpts = cliOptions{}
	gotWrapperArgs = nil
	args2 := []string{"-v", "--", "status", "-f"}
	if err := executeCLI(args2, deps, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("double-dash wrapper failed: %v", err)
	}
	if !gotOpts.verbose {
		t.Fatal("expected vproxy verbose=true before --")
	}
	want2 := []string{"status", "-f"}
	if !reflect.DeepEqual(gotWrapperArgs, want2) {
		t.Fatalf("double-dash wrapper args mismatch: got %v, want %v", gotWrapperArgs, want2)
	}
}

func TestCLI_InvalidFlagsError(t *testing.T) {
	deps := cliDeps{
		start: func(opts *cliOptions) error {
			_, err := parseServerHTTPPort(opts.httpAddr)
			return err
		},
	}

	// 1. Unknown flag on subcommand
	var stderr bytes.Buffer
	if err := executeCLI([]string{"start", "--unknown-flag"}, deps, &bytes.Buffer{}, &stderr); err == nil {
		t.Fatal("expected error for unknown flag on start")
	}

	// 2. Invalid --http port for start
	stderr.Reset()
	if err := executeCLI([]string{"start", "--http", "notaport"}, deps, &bytes.Buffer{}, &stderr); err == nil {
		t.Fatal("expected error for invalid --http port on start")
	}
}
