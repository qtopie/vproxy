//go:build !linux && !android
// +build !linux,!android

package ebpf

// Generic destination CIDR matching modes (no-op on non-Linux).
const (
	RuleModeAll       uint8 = 0
	RuleModeBypass    uint8 = 1
	RuleModeAllowlist uint8 = 2
	RuleModeDirect    uint8 = 3
)

// TCConfig configures the TC ingress BPF classifier (no-op on non-Linux).
type TCConfig struct {
	Dev             string
	ProxyMark       int
	RuleMode        uint8
	AllowAllSources bool
	UDPEnabled      bool
	BypassEnabled   bool
	SniffTCPEnabled bool
	Verbose         bool
}

func SetupTC(dev string, proxyMark int, verbose bool) error {
	return nil
}

func SetupTCWithConfig(dev string, proxyMark int, ruleMode uint8, verbose bool) error {
	return nil
}

func LoadTC(cfg TCConfig) error {
	return nil
}

func AttachTC(dev string) error {
	return nil
}

func AddMacToWhitelist(macStr string) error {
	return nil
}

func RemoveMacFromWhitelist(macStr string) error {
	return nil
}

func AddIPToWhitelist(ipStr string) error {
	return nil
}

func RemoveIPFromWhitelist(ipStr string) error {
	return nil
}

func AddBypassCIDR(cidr string) error {
	return nil
}

func RemoveBypassCIDR(cidr string) error {
	return nil
}

func AddMatchCIDR(cidr string) error {
	return nil
}

func RemoveMatchCIDR(cidr string) error {
	return nil
}

func isLittleEndian() bool {
	return false
}

func CloseTC() {
}
