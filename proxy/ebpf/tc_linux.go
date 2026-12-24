//go:build linux && !android
// +build linux,!android

package ebpf

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"unsafe"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -tags "linux,!android" -output-dir . tc_bpf bpf/tc_redirect.c

// Generic destination CIDR matching modes for LoadTC / SetupTCWithConfig.
const (
	RuleModeAll       uint8 = 0
	RuleModeBypass    uint8 = 1
	RuleModeAllowlist uint8 = 2
	RuleModeDirect    uint8 = 3
)

// TCConfig configures the TC ingress BPF classifier.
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

var (
	tcMu             sync.Mutex
	tcObjs           tc_bpfObjects
	tcAttachedFilter *netlink.BpfFilter
)

// SetupTC attaches the tc ingress classifier with default RuleModeAll and UDP enabled.
func SetupTC(dev string, proxyMark int, verbose bool) error {
	return SetupTCWithConfig(dev, proxyMark, RuleModeAll, verbose)
}

// SetupTCWithConfig loads and attaches the tc ingress classifier with an explicit destination rule mode.
func SetupTCWithConfig(dev string, proxyMark int, ruleMode uint8, verbose bool) error {
	if err := LoadTC(TCConfig{
		Dev:        dev,
		ProxyMark:  proxyMark,
		RuleMode:   ruleMode,
		UDPEnabled: true,
		Verbose:    verbose,
	}); err != nil {
		return err
	}
	if err := AttachTC(dev); err != nil {
		CloseTC()
		return err
	}
	return nil
}

// LoadTC loads the TC BPF program and maps into the kernel without attaching
// the filter to any interface yet. Callers can populate maps (CIDRs, whitelists)
// first, then invoke AttachTC(dev) to activate traffic marking atomically.
func LoadTC(cfg TCConfig) error {
	if cfg.RuleMode > RuleModeDirect {
		return fmt.Errorf("invalid tc rule_mode: %d", cfg.RuleMode)
	}

	tcMu.Lock()
	defer tcMu.Unlock()

	closeTCLocked()

	spec, err := loadTc_bpf()
	if err != nil {
		return fmt.Errorf("loading tc spec: %w", err)
	}

	boolToU8 := func(b bool) uint8 {
		if b {
			return 1
		}
		return 0
	}
	if err := spec.RewriteConstants(map[string]interface{}{
		"proxy_mark":        uint32(cfg.ProxyMark),
		"rule_mode":         cfg.RuleMode,
		"allow_all_sources": boolToU8(cfg.AllowAllSources),
		"udp_enabled":       boolToU8(cfg.UDPEnabled),
		"bypass_enabled":    boolToU8(cfg.BypassEnabled),
		"sniff_tcp_enabled": boolToU8(cfg.SniffTCPEnabled),
		"verbose_mode":      boolToU8(cfg.Verbose),
	}); err != nil {
		return fmt.Errorf("rewriting constants: %w", err)
	}

	if err := spec.LoadAndAssign(&tcObjs, nil); err != nil {
		return fmt.Errorf("loading tc objects: %w", err)
	}
	return nil
}

// AttachTC creates the clsact qdisc (if absent) and attaches the loaded TC
// ingress classifier to dev. LoadTC must have succeeded before calling AttachTC.
func AttachTC(dev string) error {
	tcMu.Lock()
	defer tcMu.Unlock()

	if tcObjs.TcIngress == nil {
		return fmt.Errorf("tc bpf program not loaded")
	}

	linkObj, err := netlink.LinkByName(dev)
	if err != nil {
		return fmt.Errorf("finding link %s: %w", dev, err)
	}

	qdisc := &netlink.GenericQdisc{
		QdiscAttrs: netlink.QdiscAttrs{
			LinkIndex: linkObj.Attrs().Index,
			Parent:    netlink.HANDLE_CLSACT,
			Handle:    0xFFFF0000,
		},
		QdiscType: "clsact",
	}
	if err := netlink.QdiscAdd(qdisc); err != nil {
		if !os.IsExist(err) && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("adding clsact qdisc on %s: %w", dev, err)
		}
	}

	filter := &netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: linkObj.Attrs().Index,
			Parent:    netlink.HANDLE_MIN_INGRESS,
			Handle:    1,
			Protocol:  unix.ETH_P_ALL,
			Priority:  1,
		},
		Fd:           tcObjs.TcIngress.FD(),
		Name:         "vproxy_ingress",
		DirectAction: true,
	}

	if err := netlink.FilterReplace(filter); err != nil {
		return fmt.Errorf("replacing tc filter on %s: %w", dev, err)
	}
	tcAttachedFilter = filter
	return nil
}

func AddMacToWhitelist(macStr string) error {
	tcMu.Lock()
	defer tcMu.Unlock()
	if tcObjs.MacWhitelist == nil {
		return fmt.Errorf("tc map not initialized")
	}
	mac, err := net.ParseMAC(macStr)
	if err != nil {
		return err
	}
	if len(mac) != 6 {
		return fmt.Errorf("invalid mac length: %d", len(mac))
	}

	// Convert MAC to u64 key (Big Endian mapping to match C implementation)
	var key uint64
	key = (uint64(mac[0]) << 40) |
		(uint64(mac[1]) << 32) |
		(uint64(mac[2]) << 24) |
		(uint64(mac[3]) << 16) |
		(uint64(mac[4]) << 8) |
		(uint64(mac[5]) << 0)

	val := uint8(1)
	return tcObjs.MacWhitelist.Put(key, val)
}

func RemoveMacFromWhitelist(macStr string) error {
	tcMu.Lock()
	defer tcMu.Unlock()
	if tcObjs.MacWhitelist == nil {
		return fmt.Errorf("tc map not initialized")
	}
	mac, err := net.ParseMAC(macStr)
	if err != nil {
		return err
	}
	if len(mac) != 6 {
		return fmt.Errorf("invalid mac length: %d", len(mac))
	}
	// Convert MAC to u64 key (Big Endian mapping to match C implementation)
	var key uint64
	key = (uint64(mac[0]) << 40) |
		(uint64(mac[1]) << 32) |
		(uint64(mac[2]) << 24) |
		(uint64(mac[3]) << 16) |
		(uint64(mac[4]) << 8) |
		(uint64(mac[5]) << 0)

	return tcObjs.MacWhitelist.Delete(key)
}

func AddIPToWhitelist(ipStr string) error {
	tcMu.Lock()
	defer tcMu.Unlock()
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return fmt.Errorf("invalid ip: %s", ipStr)
	}
	if v4 := ip.To4(); v4 != nil {
		if tcObjs.IpWhitelist == nil {
			return fmt.Errorf("tc map not initialized")
		}
		key := ipv4ToHostOrderNetBytes(v4)
		return tcObjs.IpWhitelist.Put(key, uint8(1))
	}
	if v6 := ip.To16(); v6 != nil {
		if tcObjs.Ip6Whitelist == nil {
			return fmt.Errorf("tc ipv6 map not initialized")
		}
		var key tc_bpfIpv6AddrKey
		copy(key.Addr[:], v6)
		return tcObjs.Ip6Whitelist.Put(&key, uint8(1))
	}
	return fmt.Errorf("unsupported ip: %s", ipStr)
}

func RemoveIPFromWhitelist(ipStr string) error {
	tcMu.Lock()
	defer tcMu.Unlock()
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return fmt.Errorf("invalid ip: %s", ipStr)
	}
	if v4 := ip.To4(); v4 != nil {
		if tcObjs.IpWhitelist == nil {
			return fmt.Errorf("tc map not initialized")
		}
		key := ipv4ToHostOrderNetBytes(v4)
		return tcObjs.IpWhitelist.Delete(key)
	}
	if v6 := ip.To16(); v6 != nil {
		if tcObjs.Ip6Whitelist == nil {
			return fmt.Errorf("tc ipv6 map not initialized")
		}
		var key tc_bpfIpv6AddrKey
		copy(key.Addr[:], v6)
		return tcObjs.Ip6Whitelist.Delete(&key)
	}
	return fmt.Errorf("unsupported ip: %s", ipStr)
}

func ipv4ToHostOrderNetBytes(v4 net.IP) uint32 {
	if isLittleEndian() {
		return uint32(v4[0]) | (uint32(v4[1]) << 8) | (uint32(v4[2]) << 16) | (uint32(v4[3]) << 24)
	}
	return uint32(v4[3]) | (uint32(v4[2]) << 8) | (uint32(v4[1]) << 16) | (uint32(v4[0]) << 24)
}

func isLittleEndian() bool {
	var i int32 = 0x01020304
	u := *(*byte)(unsafe.Pointer(&i))
	return u == 0x04
}

func parseIPv4CIDRKey(cidr string) (tc_bpfLpmIpv4Key, error) {
	k, err := parseCIDRKey(cidr)
	if err != nil {
		return tc_bpfLpmIpv4Key{}, err
	}
	return tc_bpfLpmIpv4Key{
		Prefixlen: k.Prefixlen,
		Addr:      k.Addr,
	}, nil
}

func parseIPv6CIDRKey(cidr string) (tc_bpfLpmIpv6Key, error) {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return tc_bpfLpmIpv6Key{}, fmt.Errorf("invalid CIDR %q: %w", cidr, err)
	}
	if ipNet.IP.To4() != nil {
		return tc_bpfLpmIpv6Key{}, fmt.Errorf("expected IPv6 CIDR, got IPv4: %s", cidr)
	}
	v6 := ipNet.IP.To16()
	if v6 == nil {
		return tc_bpfLpmIpv6Key{}, fmt.Errorf("invalid IPv6 CIDR: %s", cidr)
	}
	ones, _ := ipNet.Mask.Size()
	var key tc_bpfLpmIpv6Key
	key.Prefixlen = uint32(ones)
	copy(key.Addr[:], v6)
	return key, nil
}

func putCIDRDual(m4, m6 *ciliumebpf.Map, cidr string) error {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("invalid CIDR %q: %w", cidr, err)
	}
	if ipNet.IP.To4() != nil {
		if m4 == nil {
			return fmt.Errorf("tc map not initialized")
		}
		key, err := parseIPv4CIDRKey(cidr)
		if err != nil {
			return err
		}
		return m4.Put(&key, uint8(1))
	}
	if m6 == nil {
		return fmt.Errorf("tc ipv6 map not initialized")
	}
	key, err := parseIPv6CIDRKey(cidr)
	if err != nil {
		return err
	}
	return m6.Put(&key, uint8(1))
}

func deleteCIDRDual(m4, m6 *ciliumebpf.Map, cidr string) error {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("invalid CIDR %q: %w", cidr, err)
	}
	if ipNet.IP.To4() != nil {
		if m4 == nil {
			return fmt.Errorf("tc map not initialized")
		}
		key, err := parseIPv4CIDRKey(cidr)
		if err != nil {
			return err
		}
		return m4.Delete(&key)
	}
	if m6 == nil {
		return fmt.Errorf("tc ipv6 map not initialized")
	}
	key, err := parseIPv6CIDRKey(cidr)
	if err != nil {
		return err
	}
	return m6.Delete(&key)
}

// AddBypassCIDR inserts an IPv4 or IPv6 CIDR into dst_bypass_cidr / dst_bypass_cidr6.
func AddBypassCIDR(cidr string) error {
	tcMu.Lock()
	defer tcMu.Unlock()
	return putCIDRDual(tcObjs.DstBypassCidr, tcObjs.DstBypassCidr6, cidr)
}

// RemoveBypassCIDR deletes an IPv4 or IPv6 CIDR from dst_bypass_cidr / dst_bypass_cidr6.
func RemoveBypassCIDR(cidr string) error {
	tcMu.Lock()
	defer tcMu.Unlock()
	return deleteCIDRDual(tcObjs.DstBypassCidr, tcObjs.DstBypassCidr6, cidr)
}

// AddMatchCIDR inserts an IPv4 or IPv6 CIDR into dst_match_cidr / dst_match_cidr6.
func AddMatchCIDR(cidr string) error {
	tcMu.Lock()
	defer tcMu.Unlock()
	return putCIDRDual(tcObjs.DstMatchCidr, tcObjs.DstMatchCidr6, cidr)
}

// RemoveMatchCIDR deletes an IPv4 or IPv6 CIDR from dst_match_cidr / dst_match_cidr6.
func RemoveMatchCIDR(cidr string) error {
	tcMu.Lock()
	defer tcMu.Unlock()
	return deleteCIDRDual(tcObjs.DstMatchCidr, tcObjs.DstMatchCidr6, cidr)
}

func closeTCLocked() {
	if tcAttachedFilter != nil {
		_ = netlink.FilterDel(tcAttachedFilter)
		tcAttachedFilter = nil
	}
	_ = tcObjs.Close()
	tcObjs = tc_bpfObjects{}
}

// CloseTC detaches the TC ingress filter (if attached) and closes all BPF maps/programs.
func CloseTC() {
	tcMu.Lock()
	defer tcMu.Unlock()
	closeTCLocked()
}
