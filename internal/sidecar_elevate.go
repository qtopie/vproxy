package internal

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// ElevateResult represents the outcome of setup_privileges.
type ElevateResult struct {
	OK      bool   `json:"ok"`
	Method  string `json:"method"`
	Message string `json:"message"`
}

// ElevateRunner executes a system elevation command. Injectable for tests.
type ElevateRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

func defaultElevateRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// RunLinuxPrivilegeSetup grants the current binary Linux eBPF/transparent proxy
// capabilities and sets up /sys/fs/cgroup/vproxy without starting any daemon.
func RunLinuxPrivilegeSetup() error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("privilege setup is only supported on linux")
	}
	if !isProcessElevated() {
		return fmt.Errorf("privilege setup requires root privileges")
	}
	bin, err := resolveSelfBinary()
	if err != nil {
		return err
	}
	sudoUser := os.Getenv("SUDO_USER")
	if sudoUser == "" {
		sudoUser = os.Getenv("PKEXEC_UID")
	}
	if sudoUser == "" {
		sudoUser = "root"
	}
	if out, err := exec.Command("setcap", "cap_net_admin,cap_net_bind_service,cap_bpf,cap_sys_resource+ep", bin).CombinedOutput(); err != nil {
		return fmt.Errorf("setcap failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("mkdir", "-p", "/sys/fs/cgroup/vproxy").CombinedOutput(); err != nil {
		return fmt.Errorf("mkdir /sys/fs/cgroup/vproxy failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("chown", "-R", sudoUser, "/sys/fs/cgroup/vproxy").CombinedOutput(); err != nil {
		return fmt.Errorf("chown /sys/fs/cgroup/vproxy failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// buildSetupCommand constructs the privilege-setup command for `--setup`
// (without spawning a background daemon). Only supported on Linux via pkexec;
// Windows/macOS sidecar subprocesses cannot elevate in-place.
func buildSetupCommand(goos, binaryPath string) (method, cmdName string, cmdArgs []string, err error) {
	if strings.TrimSpace(binaryPath) == "" {
		return "", "", nil, fmt.Errorf("plugin binary path is empty")
	}

	switch goos {
	case "linux":
		return "pkexec", "pkexec", []string{binaryPath, "--setup"}, nil
	case "windows", "darwin":
		return "unsupported_in_place", "", nil, fmt.Errorf("%s sidecar subprocess cannot elevate in-place; please run cosmos-star as Administrator/root or use standard proxy mode", goos)
	default:
		return "unsupported_in_place", "", nil, fmt.Errorf("%s privilege setup is not supported in-place", goos)
	}
}

func resolveSelfBinary() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		return resolved, nil
	}
	return exe, nil
}

func defaultPrivilegeCheck(goos string) (bool, string) {
	if isProcessElevated() {
		return true, ""
	}
	if goos == "linux" {
		// Linux pre-authorized mode: /sys/fs/cgroup/vproxy owned by current user
		if info, err := os.Stat("/sys/fs/cgroup/vproxy"); err == nil && info.IsDir() {
			testFile := filepath.Join("/sys/fs/cgroup/vproxy", ".vproxy_perm_probe")
			if f, err := os.OpenFile(testFile, os.O_CREATE|os.O_WRONLY, 0600); err == nil {
				_ = f.Close()
				_ = os.Remove(testFile)
				return true, ""
			}
		}
		return false, "linux transparent mode requires root or pre-authorized cgroup/capabilities (run setup_privileges or 'sudo cosmos-star-plugin --setup')"
	}
	if goos == "windows" {
		return false, "windows transparent mode requires Administrator privileges (start cosmos-star as Administrator)"
	}
	return false, fmt.Sprintf("%s transparent mode requires elevated privileges (start cosmos-star with elevated privileges)", runtime.GOOS)
}
