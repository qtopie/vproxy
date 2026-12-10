package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	vlink "github.com/qtopie/vproxy/internal"
	"github.com/qtopie/vproxy/proxy/tproxy"
)

func main() {
	if err := executeCLI(os.Args[1:], defaultCLIDeps(), os.Stdout, os.Stderr); err != nil {
		os.Exit(1)
	}
}

func defaultCLIDeps() cliDeps {
	return cliDeps{
		version: printVersion,
		connect: func(host, port, proxyAddr string) error {
			return runConnect(host, port, proxyAddr, os.Stdin, os.Stdout)
		},
		status: func(opts *cliOptions) error {
			printStatus(opts.configPath, vlink.GetPIDFilePath())
			return nil
		},
		clean: func(opts *cliOptions) error {
			requireElevatedPrivileges("clean")
			stopBackgroundServer()
			vlink.SetVerbose(opts.verbose)
			tproxy.Cleanup()
			fmt.Println("vproxy: environment cleaned.")
			return nil
		},
		stop: func(opts *cliOptions) error {
			stopBackgroundServer()
			fmt.Println("vproxy: background server stopped.")
			return nil
		},
		initCmd: func(opts *cliOptions) error {
			if _, err := parseServerHTTPPort(opts.httpAddr); err != nil {
				return err
			}
			requireElevatedPrivileges("init")

			_, resolvedPath, err := vlink.LoadConfig(opts.configPath)
			if err != nil {
				vlink.Fatalf("init failed: %v", err)
			}
			if absPath, err := filepath.Abs(resolvedPath); err == nil {
				resolvedPath = absPath
			}

			if binary, err := os.Executable(); err == nil {
				performPrivilegedInitSetup(binary)
			}

			pidFile := vlink.GetPIDFilePath()
			if err := startBackgroundServer(opts, resolvedPath, pidFile); err != nil {
				vlink.Fatalf("init failed: %v", err)
			}
			return nil
		},
		start: func(opts *cliOptions) error {
			httpPort, err := parseServerHTTPPort(opts.httpAddr)
			if err != nil {
				return err
			}
			cfg, finalPath, err := vlink.LoadConfig(opts.configPath)
			if err != nil {
				vlink.Fatalf("Failed to load config: %v", err)
			}
			vproxy := &vlink.App{
				Config:     cfg,
				ConfigPath: finalPath,
				LocalSocks: opts.localSocks,
				LocalHTTP:  httpPort,
				LocalTrans: opts.localTrans,
			}
			vproxy.RunServer()
			return nil
		},
		wrapper: func(opts *cliOptions, args []string) error {
			return runWrapperCommand(opts, args)
		},
	}
}

func printStatus(configPath, pidFile string) {
	fmt.Printf("vproxy status:\n")

	// 1. Check for background daemon via PID file
	data, err := os.ReadFile(pidFile)
	if err == nil {
		pid, _ := strconv.Atoi(strings.TrimSpace(string(data)))
		if pid > 0 && isPIDAlive(pid) {
			fmt.Printf("  Background Daemon: Running (PID: %d)\n", pid)

			// 2. Try to get detailed status via IPC (Linux only; Windows uses Wintun TUN mode without Unix socket IPC)
			if runtime.GOOS == "windows" {
				fmt.Printf("  Mode:              Windows TUN (Wintun)\n")
			} else if resp, err := vlink.RequestStatus(); err == nil {
				fmt.Printf("  Version:           %s\n", resp.Version)
				fmt.Printf("  Uptime:            %s\n", resp.Uptime)
			} else {
				fmt.Printf("  IPC Detail:        Unavailable (%v)\n", err)
			}
		} else {
			fmt.Printf("  Background Daemon: Stale PID file found (PID: %d)\n", pid)
		}
	} else {
		fmt.Printf("  Background Daemon: Not running\n")
	}

	fmt.Printf("  Config Path:       %s\n", configPath)
}

func runWrapperCommand(opts *cliOptions, args []string) error {
	httpPort, err := parseServerHTTPPort(opts.httpAddr)
	if err != nil {
		return err
	}

	isVerbose := opts.verbose || os.Getenv("VP_VERBOSE") == "1"
	if isVerbose {
		vlink.SetVerbose(true)
	}

	// Redirect logs to a file to keep console clean for the wrapped command,
	// unless verbose mode is requested.
	if !isVerbose {
		logPath := filepath.Join(os.TempDir(), fmt.Sprintf("vproxy-%d.log", os.Getpid()))
		f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if err == nil {
			vlink.SetOutput(f)
			vlink.Infof("vproxy: logging to %s", logPath)
		} else {
			fmt.Fprintf(os.Stderr, "vproxy: failed to open log file %s: %v\n", logPath, err)
		}
	}

	if isVerbose {
		vlink.Debugf("Verbose mode enabled (VP_VERBOSE=1 or -v)")
	}

	cfg, finalPath, err := vlink.LoadConfig(opts.configPath)
	if err != nil {
		vlink.Fatalf("Failed to load config: %v", err)
	}

	vproxy := &vlink.App{
		Config:     cfg,
		ConfigPath: finalPath,
		LocalSocks: opts.localSocks,
		LocalHTTP:  httpPort,
		LocalTrans: opts.localTrans,
	}
	vlink.Debugf("vproxy app initialized with config: %s", finalPath)

	// If it's a command like 'vproxy agy'
	cmdName := args[0]
	vlink.Debugf("Target command: %s", cmdName)

	// 1. Ensure the command is in our PROCESS proxy list
	ensureProcessInConfig(finalPath, cfg, cmdName)

	// 2. Run the command.
	vproxy.RunWrapper(args)
	return nil
}

func printVersion() {
	info := vlink.GetVersionInfo()
	details := []string{}
	if info.GitCommit != "" {
		dirty := ""
		if info.GitDirty {
			dirty = " (dirty)"
		}
		details = append(details, fmt.Sprintf("commit: %s%s", info.GitCommit, dirty))
	}
	if info.BuildDate != "" {
		details = append(details, fmt.Sprintf("built: %s", info.BuildDate))
	}
	details = append(details, fmt.Sprintf("go: %s", info.GoVersion))
	details = append(details, info.Platform)

	fmt.Printf("vproxy version %s (%s)\n", info.Version, strings.Join(details, ", "))
}

func startBackgroundServer(opts *cliOptions, config, pidFile string) error {
	// Check if already running
	if data, err := os.ReadFile(pidFile); err == nil {
		pid, _ := strconv.Atoi(strings.TrimSpace(string(data)))
		if pid > 0 && isPIDAlive(pid) {
			fmt.Fprintln(os.Stderr, "vproxy is already running. Run 'vproxy clean' first if you want to restart.")
			return nil
		}
		// Stale PID file; clean it up
		_ = os.Remove(pidFile)
	}

	binary, _ := os.Executable()
	bgArgs := []string{"-c", config}
	if opts.useTun {
		bgArgs = append(bgArgs, "--tun")
	}
	if opts.verbose {
		bgArgs = append(bgArgs, "-v")
	}
	if opts.localSocks > 0 {
		bgArgs = append(bgArgs, "--socks", strconv.Itoa(opts.localSocks))
	}
	if opts.httpAddr != "" && opts.httpAddr != "8118" {
		bgArgs = append(bgArgs, "--http", opts.httpAddr)
	}
	if opts.localTrans != 10080 {
		bgArgs = append(bgArgs, "--trans", strconv.Itoa(opts.localTrans))
	}
	bgArgs = append(bgArgs, "start")
	readyFile := filepath.Join(os.TempDir(), fmt.Sprintf("vproxy-ready-%d", time.Now().UnixNano()))
	_ = os.Remove(readyFile)
	cmd := exec.Command(binary, bgArgs...)
	prepareDaemonCommand(cmd)
	// Inherit environment but set a marker
	cmd.Env = append(os.Environ(), "VP_BACKGROUND=1", "VP_READY_FILE="+readyFile)

	// In daemon mode, child process automatically sets up bounded rotating file logging in InitBackgroundLogging.
	// Stdout/Stderr must be bound to a concrete *os.File to avoid parent pipe closure triggering SIGPIPE.
	logFile := filepath.Join(os.TempDir(), "vproxy.log")
	if logF, err := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644); err == nil {
		cmd.Stdout = logF
		cmd.Stderr = logF
	} else if devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0); err == nil {
		cmd.Stdout = devNull
		cmd.Stderr = devNull
	}

	err := cmd.Start()
	if err != nil {
		return fmt.Errorf("failed to start background server: %w", err)
	}

	os.WriteFile(pidFile, []byte(fmt.Sprintf("%d", cmd.Process.Pid)), 0644)
	fmt.Fprintf(os.Stderr, "vproxy: started in background (PID: %d, Log: %s)\n", cmd.Process.Pid, logFile)
	if runtime.GOOS != "windows" {
		fmt.Fprintln(os.Stderr, "vproxy: environment initialized.")
		return nil
	}

	exitCh := make(chan error, 1)
	go func() {
		exitCh <- cmd.Wait()
	}()
	startupTimeout := 15 * time.Second
	if err := waitForReadyFile(readyFile, startupTimeout, func() bool {
		select {
		case exitErr := <-exitCh:
			exitCh <- exitErr
			return false
		default:
			return true
		}
	}); err != nil {
		_ = cmd.Process.Kill()
		<-exitCh
		_ = os.Remove(pidFile)
		tproxy.Cleanup()
		return fmt.Errorf("background server did not become ready within %s: %w", startupTimeout, err)
	}
	_ = os.Remove(readyFile)
	fmt.Fprintln(os.Stderr, "vproxy: TUN environment initialized and ready.")
	return nil
}

func waitForReadyFile(path string, timeout time.Duration, processAlive func() bool) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		if !processAlive() {
			return fmt.Errorf("background server exited before signaling readiness")
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("readiness file was not created")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func stopBackgroundServer() {
	pidFile := vlink.GetPIDFilePath()
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return
	}
	pid, _ := strconv.Atoi(string(data))
	process, err := os.FindProcess(pid)
	if err == nil {
		stopProcess(process)
		// Wait a bit for cleanup
		time.Sleep(1 * time.Second)
	}
	os.Remove(pidFile)
	tproxy.Cleanup()
}

func ensureProcessInConfig(path string, cfg *vlink.Config, proc string) {
	rule := fmt.Sprintf("PROCESS,%s,PROXY", proc)
	exists := false
	for _, r := range cfg.Rules {
		if strings.Contains(r, proc) {
			exists = true
			break
		}
	}
	if !exists {
		// Prepend the rule to ensure it has the highest priority
		cfg.Rules = append([]string{rule}, cfg.Rules...)
		// Save back to config
		data, _ := json.MarshalIndent(cfg, "", "  ")
		os.WriteFile(path, data, 0644)
		vlink.Infof("vproxy: added '%s' to proxy rules (priority: high)", proc)
	}
}
