//go:build linux && !android

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/qtopie/vproxy/internal/dns"
	"github.com/qtopie/vproxy/proxy/ebpf"
	"github.com/qtopie/vproxy/proxy/sniff"
	"github.com/qtopie/vproxy/socks"
	"golang.org/x/sys/unix"
)

const (
	defaultDialTimeout        = 10 * time.Second
	defaultUDPSessionIdleTTL  = 60 * time.Second
	defaultMaxUDPSessions     = 256
	defaultShutdownGraceDelay = 2 * time.Second
)

// Config holds all runtime settings loaded from an external JSON file.
// No routing lists, regions, or policy rules are hardcoded in this binary.
type Config struct {
	Dev              string   `json:"dev"`
	ListenAddr       string   `json:"listen_addr"`
	UpstreamSOCKS    string   `json:"upstream_socks"`
	ProxyMark        int      `json:"proxy_mark"`
	BypassMark       int      `json:"bypass_mark"`
	RuleMode         string   `json:"rule_mode"` // "proxy"/"all" | "direct" | "bypass" | "allowlist"
	AllSources       bool     `json:"all_sources"`
	MacWhitelist     []string `json:"mac_whitelist"`
	IPWhitelist      []string `json:"ip_whitelist"`
	BypassCIDRFile   string   `json:"bypass_cidr_file"`
	MatchCIDRFile    string   `json:"match_cidr_file"`
	MatchDomainsFile string   `json:"match_domains_file"`
	DNSListenAddr    string   `json:"dns_listen_addr"`
	DNSUpstream      string   `json:"dns_upstream"`
	UDPEnabled       bool     `json:"udp_enabled"`
	Verbose          bool     `json:"verbose"`
}

func (c *Config) shouldAllowAllSources() bool {
	return c.AllSources || (len(c.MacWhitelist) == 0 && len(c.IPWhitelist) == 0)
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &Config{
		Dev:        "br-lan",
		ListenAddr: ":12345",
		ProxyMark:  0x1,
		BypassMark: 0xff,
		RuleMode:   "all",
	}
	if err := json.Unmarshal(b, cfg); err != nil {
		return nil, err
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) validate() error {
	if strings.TrimSpace(c.Dev) == "" {
		return fmt.Errorf("dev must not be empty")
	}
	if strings.TrimSpace(c.ListenAddr) == "" {
		return fmt.Errorf("listen_addr must not be empty")
	}
	if strings.TrimSpace(c.UpstreamSOCKS) == "" {
		return fmt.Errorf("upstream_socks must not be empty")
	}
	if _, _, err := net.SplitHostPort(c.UpstreamSOCKS); err != nil {
		return fmt.Errorf("invalid upstream_socks %q: %w", c.UpstreamSOCKS, err)
	}
	if _, err := parseRuleMode(c.RuleMode); err != nil {
		return err
	}
	if strings.TrimSpace(c.DNSListenAddr) != "" {
		if strings.TrimSpace(c.DNSUpstream) == "" {
			return fmt.Errorf("dns_upstream must not be empty when dns_listen_addr is set")
		}
		if _, _, err := net.SplitHostPort(c.DNSUpstream); err != nil {
			return fmt.Errorf("invalid dns_upstream %q: %w", c.DNSUpstream, err)
		}
	}
	return nil
}

func parseRuleMode(mode string) (uint8, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "all", "proxy":
		return ebpf.RuleModeAll, nil
	case "bypass":
		return ebpf.RuleModeBypass, nil
	case "allowlist":
		return ebpf.RuleModeAllowlist, nil
	case "direct":
		return ebpf.RuleModeDirect, nil
	default:
		return 0, fmt.Errorf("unknown rule_mode %q (expected proxy|all|direct|bypass|allowlist)", mode)
	}
}

// forEachRuleLine iterates non-empty, comment-stripped lines of a rule file.
func forEachRuleLine(path string, fn func(lineNo int, line string) error) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	lineNo := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if err := fn(lineNo, line); err != nil {
			return err
		}
	}
	return sc.Err()
}

func loadCIDRFile(path string, addFn func(string) error) (int, error) {
	count := 0
	err := forEachRuleLine(path, func(_ int, line string) error {
		if err := addFn(line); err != nil {
			if errors.Is(err, unix.E2BIG) || errors.Is(err, syscall.E2BIG) {
				return fmt.Errorf("cidr map full at entry %d (%q) in %s: %w", count+1, line, path, err)
			}
			log.Printf("vproxyz: skip cidr %q in %s: %v", line, path, err)
			return nil
		}
		count++
		return nil
	})
	return count, err
}

func parseCIDRListFile(path string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	err := forEachRuleLine(path, func(lineNo int, line string) error {
		_, ipNet, err := net.ParseCIDR(line)
		if err != nil {
			return fmt.Errorf("%s:%d: invalid CIDR %q: %w", path, lineNo, line, err)
		}
		nets = append(nets, ipNet)
		return nil
	})
	return nets, err
}

func loadDomainFile(path string) (*sniff.DomainMatcher, error) {
	m := sniff.NewDomainMatcher()
	err := forEachRuleLine(path, func(_ int, line string) error {
		m.Add(line)
		return nil
	})
	return m, err
}

func validateConfigDeep(cfg *Config) (bypassCount, matchCount int, err error) {
	if err := cfg.validate(); err != nil {
		return 0, 0, err
	}
	for _, mac := range cfg.MacWhitelist {
		parsed, err := net.ParseMAC(mac)
		if err != nil || len(parsed) != 6 {
			return 0, 0, fmt.Errorf("invalid mac_whitelist entry %q", mac)
		}
	}
	for _, ipStr := range cfg.IPWhitelist {
		if net.ParseIP(ipStr) == nil {
			return 0, 0, fmt.Errorf("invalid ip_whitelist entry %q", ipStr)
		}
	}
	bypassNets, err := parseCIDRListFile(cfg.BypassCIDRFile)
	if err != nil {
		return 0, 0, fmt.Errorf("bypass_cidr_file: %w", err)
	}
	matchNets, err := parseCIDRListFile(cfg.MatchCIDRFile)
	if err != nil {
		return 0, 0, fmt.Errorf("match_cidr_file: %w", err)
	}
	if _, err := loadDomainFile(cfg.MatchDomainsFile); err != nil {
		return 0, 0, fmt.Errorf("match_domains_file: %w", err)
	}
	return len(bypassNets), len(matchNets), nil
}

func matchAnyCIDR(nets []*net.IPNet, ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func markControl(bypassMark int) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, bypassMark)
		}); err != nil {
			return err
		}
		return sockErr
	}
}

func listenTransparentTCP(ctx context.Context, addr string) (net.Listener, error) {
	lc := net.ListenConfig{
		Control: func(network, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
					sockErr = err
					return
				}
				if network == "tcp6" {
					if err := unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1); err != nil {
						sockErr = err
						return
					}
					_ = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1)
					return
				}
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return lc.Listen(ctx, "tcp4", addr)
	}
	return ln, nil
}

func listenTransparentUDP(addr string) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(network, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
					sockErr = err
					return
				}
				if network == "udp6" {
					if err := unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1); err != nil {
						sockErr = err
						return
					}
					if err := unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_RECVORIGDSTADDR, 1); err != nil {
						sockErr = err
						return
					}
					_ = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1)
					_ = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1)
					return
				}
				if err := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1); err != nil {
					sockErr = err
					return
				}
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), "udp", addr)
	if err != nil {
		pc, err = lc.ListenPacket(context.Background(), "udp4", addr)
		if err != nil {
			return nil, err
		}
	}
	return pc.(*net.UDPConn), nil
}

func normalizeUDPAddr(a *net.UDPAddr) *net.UDPAddr {
	if a == nil {
		return nil
	}
	if v4 := a.IP.To4(); v4 != nil {
		return &net.UDPAddr{IP: v4, Port: a.Port}
	}
	if v6 := a.IP.To16(); v6 != nil {
		ip := make(net.IP, net.IPv6len)
		copy(ip, v6)
		return &net.UDPAddr{IP: ip, Port: a.Port, Zone: a.Zone}
	}
	return a
}

func normalizeHostPort(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return net.JoinHostPort(v4.String(), port)
		}
		return net.JoinHostPort(ip.String(), port)
	}
	return addr
}

// parseOrigDst extracts the original IPv4 or IPv6 destination address from
// IP_RECVORIGDSTADDR / IPV6_RECVORIGDSTADDR control messages without unsafe pointer casts.
func parseOrigDst(oob []byte) (*net.UDPAddr, error) {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, err
	}
	for _, msg := range msgs {
		if msg.Header.Level == syscall.SOL_IP && msg.Header.Type == unix.IP_RECVORIGDSTADDR {
			if len(msg.Data) < 8 {
				return nil, fmt.Errorf("truncated IP_RECVORIGDSTADDR control message: %d bytes", len(msg.Data))
			}
			port := int(binary.BigEndian.Uint16(msg.Data[2:4]))
			ip := net.IPv4(msg.Data[4], msg.Data[5], msg.Data[6], msg.Data[7])
			return &net.UDPAddr{IP: ip, Port: port}, nil
		}
		if msg.Header.Level == syscall.SOL_IPV6 && msg.Header.Type == unix.IPV6_RECVORIGDSTADDR {
			if len(msg.Data) < 24 {
				return nil, fmt.Errorf("truncated IPV6_RECVORIGDSTADDR control message: %d bytes", len(msg.Data))
			}
			port := int(binary.BigEndian.Uint16(msg.Data[2:4]))
			ip := make(net.IP, net.IPv6len)
			copy(ip, msg.Data[8:24])
			return normalizeUDPAddr(&net.UDPAddr{IP: ip, Port: port}), nil
		}
	}
	return nil, fmt.Errorf("missing IP_RECVORIGDSTADDR/IPV6_RECVORIGDSTADDR control message")
}

func collectLocalIPs() map[string]struct{} {
	ips := map[string]struct{}{
		"127.0.0.1": {},
		"::1":       {},
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ips
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
			if v4 := ipNet.IP.To4(); v4 != nil {
				ips[v4.String()] = struct{}{}
			} else {
				ips[ipNet.IP.String()] = struct{}{}
			}
		}
	}
	return ips
}

func isSelfProxyTarget(targetAddr string, listenPort int, localIPs map[string]struct{}) bool {
	if listenPort <= 0 {
		return false
	}
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port != listenPort {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	_, isLocal := localIPs[ip.String()]
	return isLocal
}

func closeWrite(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = conn.Close()
}

func relayBiDir(left, right net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(right, left)
		closeWrite(right)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(left, right)
		closeWrite(left)
	}()
	wg.Wait()
}

type tcpRouter struct {
	upstream    *socks.Socks5Proxy
	dialControl func(network, address string, c syscall.RawConn) error
	ruleMode    uint8
	matchCIDRs  []*net.IPNet
	domains     *sniff.DomainMatcher
	fakeIPs     *dns.FakeIPPool
	listenPort  int
	localIPs    map[string]struct{}
	verbose     bool
}

func (r *tcpRouter) handle(ctx context.Context, client net.Conn) {
	defer client.Close()
	origDst := normalizeHostPort(client.LocalAddr().String())
	if isSelfProxyTarget(origDst, r.listenPort, r.localIPs) {
		if r.verbose {
			log.Printf("vproxyz: drop self-loop tcp %s -> %s", client.RemoteAddr(), origDst)
		}
		return
	}

	host, port, err := net.SplitHostPort(origDst)
	if err != nil {
		return
	}
	dstIP := net.ParseIP(host)

	conn := client
	dialTarget := origDst
	useProxy := true

	// 1. Fake-IP lookup always takes priority and recovers the original domain.
	if dom := r.fakeIPs.GetDomain(dstIP); dom != "" {
		dialTarget = net.JoinHostPort(dom, port)
		useProxy = true
	} else if r.ruleMode == ebpf.RuleModeDirect {
		useProxy = false
	} else if r.ruleMode == ebpf.RuleModeAllowlist && r.domains.Len() > 0 {
		// 2. In allowlist mode with domains, CIDR match proxies directly;
		//    otherwise peek TLS SNI / HTTP Host to decide proxy vs direct.
		if matchAnyCIDR(r.matchCIDRs, dstIP) {
			useProxy = true
		} else {
			var sniffed string
			conn, sniffed = sniff.SniffConn(client, 1500*time.Millisecond)
			if sniffed != "" && r.domains.Match(sniffed) {
				dialTarget = net.JoinHostPort(sniffed, port)
				useProxy = true
				if r.verbose {
					log.Printf("vproxyz: tcp domain match %s -> %s (proxy)", origDst, dialTarget)
				}
			} else {
				useProxy = false
				if r.verbose {
					log.Printf("vproxyz: tcp domain miss %s (sni=%q) (direct)", origDst, sniffed)
				}
			}
		}
	}

	var target net.Conn
	if useProxy {
		target, err = r.upstream.DialTCP(ctx, dialTarget, defaultDialTimeout, r.dialControl)
	} else {
		d := &net.Dialer{
			Timeout: defaultDialTimeout,
			Control: r.dialControl,
		}
		target, err = d.DialContext(ctx, "tcp", origDst)
	}
	if err != nil {
		if r.verbose {
			log.Printf("vproxyz: tcp dial %s (proxy=%v) failed: %v", dialTarget, useProxy, err)
		}
		return
	}
	defer target.Close()

	relayBiDir(conn, target)
}

type udpReplyFunc func(src *net.UDPAddr, clientAddr *net.UDPAddr, payload []byte) error

type udpSession struct {
	assoc      *socks.UDPAssociate
	clientAddr *net.UDPAddr
}

type pendingUDPSession struct {
	done chan struct{}
	sess *udpSession
	err  error
}

// udpNAT maintains per-client SOCKS5 UDP ASSOCIATE sessions with a session cap,
// singleflight dial deduplication, and idle timeout.
type udpNAT struct {
	upstream    *socks.Socks5Proxy
	dialControl func(network, address string, c syscall.RawConn) error
	fakeIPs     *dns.FakeIPPool
	replyFn     udpReplyFunc
	idleTTL     time.Duration
	maxSessions int
	listenPort  int
	localIPs    map[string]struct{}
	verbose     bool

	mu       sync.Mutex
	sessions map[string]*udpSession
	pending  map[string]*pendingUDPSession
}

func newUDPNAT(upstream *socks.Socks5Proxy, dialControl func(network, address string, c syscall.RawConn) error, bypassMark, listenPort int, localIPs map[string]struct{}, verbose bool) *udpNAT {
	return &udpNAT{
		upstream:    upstream,
		dialControl: dialControl,
		replyFn: func(src, clientAddr *net.UDPAddr, payload []byte) error {
			replyBack, err := dialTransparentUDP(src, bypassMark)
			if err != nil {
				return err
			}
			defer replyBack.Close()
			_, err = replyBack.WriteToUDP(payload, clientAddr)
			return err
		},
		idleTTL:     defaultUDPSessionIdleTTL,
		maxSessions: defaultMaxUDPSessions,
		listenPort:  listenPort,
		localIPs:    localIPs,
		verbose:     verbose,
		sessions:    make(map[string]*udpSession),
		pending:     make(map[string]*pendingUDPSession),
	}
}

func (n *udpNAT) closeAll() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, s := range n.sessions {
		_ = s.assoc.Close()
		delete(n.sessions, k)
	}
}

func (n *udpNAT) removeSession(key string, target *udpSession) {
	n.mu.Lock()
	if cur, ok := n.sessions[key]; ok && cur == target {
		delete(n.sessions, key)
	}
	n.mu.Unlock()
	_ = target.assoc.Close()
}

func (n *udpNAT) getOrCreate(ctx context.Context, clientAddr *net.UDPAddr) (*udpSession, error) {
	key := clientAddr.String()

	n.mu.Lock()
	if s, ok := n.sessions[key]; ok {
		n.mu.Unlock()
		return s, nil
	}
	if p, ok := n.pending[key]; ok {
		n.mu.Unlock()
		select {
		case <-p.done:
			return p.sess, p.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if len(n.sessions)+len(n.pending) >= n.maxSessions {
		n.mu.Unlock()
		return nil, fmt.Errorf("udp session limit reached (%d)", n.maxSessions)
	}
	p := &pendingUDPSession{done: make(chan struct{})}
	n.pending[key] = p
	n.mu.Unlock()

	assoc, err := n.upstream.DialUDPAssociate(ctx, defaultDialTimeout, n.dialControl)

	n.mu.Lock()
	delete(n.pending, key)
	if err != nil {
		p.err = err
		close(p.done)
		n.mu.Unlock()
		return nil, err
	}
	s := &udpSession{
		assoc:      assoc,
		clientAddr: clientAddr,
	}
	n.sessions[key] = s
	p.sess = s
	close(p.done)
	n.mu.Unlock()

	go n.readLoop(ctx, key, s)
	return s, nil
}

func (n *udpNAT) readLoop(ctx context.Context, key string, s *udpSession) {
	defer n.removeSession(key, s)

	buf := make([]byte, 64*1024)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_ = s.assoc.SetReadDeadline(time.Now().Add(n.idleTTL))
		rn, srcSocksAddr, err := s.assoc.RecvFrom(buf)
		if err != nil {
			if n.verbose && ctx.Err() == nil {
				var ne net.Error
				if !errors.As(err, &ne) || !ne.Timeout() {
					log.Printf("vproxyz: udp recv for %s ended: %v", key, err)
				}
			}
			return
		}
		srcAddr, err := net.ResolveUDPAddr("udp", srcSocksAddr.String())
		if err != nil || srcAddr.IP == nil {
			continue
		}
		srcAddr = normalizeUDPAddr(srcAddr)
		if err := n.replyFn(srcAddr, s.clientAddr, buf[:rn]); err != nil && n.verbose {
			log.Printf("vproxyz: udp reply %s -> %s failed: %v", srcAddr, s.clientAddr, err)
		}
	}
}

func (n *udpNAT) handlePacket(ctx context.Context, clientAddr, origDst *net.UDPAddr, payload []byte) {
	if isSelfProxyTarget(origDst.String(), n.listenPort, n.localIPs) {
		if n.verbose {
			log.Printf("vproxyz: drop self-loop udp %s -> %s", clientAddr, origDst)
		}
		return
	}
	targetStr := origDst.String()
	if dom := n.fakeIPs.GetDomain(origDst.IP); dom != "" {
		targetStr = net.JoinHostPort(dom, strconv.Itoa(origDst.Port))
	}
	dstAddr := socks.ParseAddr(targetStr)
	if dstAddr == nil {
		return
	}
	sess, err := n.getOrCreate(ctx, clientAddr)
	if err != nil {
		if n.verbose {
			log.Printf("vproxyz: udp associate for %s failed: %v", clientAddr, err)
		}
		return
	}
	_ = sess.assoc.SetReadDeadline(time.Now().Add(n.idleTTL))
	if err := sess.assoc.SendTo(dstAddr, payload); err != nil {
		if n.verbose {
			log.Printf("vproxyz: udp send %s -> %s failed: %v", clientAddr, origDst, err)
		}
		n.removeSession(clientAddr.String(), sess)
	}
}

func runUDP(ctx context.Context, conn *net.UDPConn, nat *udpNAT) {
	buf := make([]byte, 64*1024)
	oob := make([]byte, 1024)
	// Bounded concurrency pool so slow upstream UDP ASSOCIATE handshakes never block
	// the main receive loop or spawn unbounded goroutines under UDP bursts.
	sem := make(chan struct{}, defaultMaxUDPSessions)

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		n, oobn, _, clientAddr, err := conn.ReadMsgUDP(buf, oob)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				continue
			}
		}
		origDst, err := parseOrigDst(oob[:oobn])
		if err != nil {
			continue
		}
		payload := make([]byte, n)
		copy(payload, buf[:n])
		normClient := normalizeUDPAddr(clientAddr)

		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem }()
				nat.handlePacket(ctx, normClient, origDst, payload)
			}()
		default:
			if nat.verbose {
				log.Printf("vproxyz: drop udp packet from %s (worker queue full)", normClient)
			}
		}
	}
}

func dialTransparentUDP(src *net.UDPAddr, bypassMark int) (*net.UDPConn, error) {
	src = normalizeUDPAddr(src)
	isV4 := src.IP.To4() != nil
	network := "udp6"
	if isV4 {
		network = "udp4"
	}
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
					sockErr = err
					return
				}
				if isV4 {
					if err := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1); err != nil {
						sockErr = err
						return
					}
				} else {
					if err := unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1); err != nil {
						sockErr = err
						return
					}
				}
				if bypassMark != 0 {
					sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, bypassMark)
				}
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), network, src.String())
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

func main() {
	cfgPath := flag.String("c", "/opt/vproxyz/config.json", "path to config JSON")
	validateOnly := flag.Bool("validate", false, "validate config and CIDR files without starting")
	flag.Parse()

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("vproxyz: load config: %v", err)
	}
	allowAllSources := cfg.shouldAllowAllSources()
	if *validateOnly {
		bypassN, matchN, err := validateConfigDeep(cfg)
		if err != nil {
			log.Fatalf("vproxyz: validate failed: %v", err)
		}
		log.Printf("vproxyz: config OK (dev=%s listen=%s upstream=%s rule_mode=%s all_sources=%v udp=%v bypass_cidrs=%d match_cidrs=%d macs=%d ips=%d dns=%q)",
			cfg.Dev, cfg.ListenAddr, cfg.UpstreamSOCKS, cfg.RuleMode, allowAllSources, cfg.UDPEnabled,
			bypassN, matchN, len(cfg.MacWhitelist), len(cfg.IPWhitelist), cfg.DNSListenAddr)
		return
	}
	mode, err := parseRuleMode(cfg.RuleMode)
	if err != nil {
		log.Fatalf("vproxyz: %v", err)
	}

	domains, err := loadDomainFile(cfg.MatchDomainsFile)
	if err != nil {
		log.Fatalf("vproxyz: load match_domains_file: %v", err)
	}
	matchCIDRList, err := parseCIDRListFile(cfg.MatchCIDRFile)
	if err != nil {
		log.Fatalf("vproxyz: parse match_cidr_file: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// 1. Bind transparent TCP/UDP listeners BEFORE attaching TC filter so no packets are blackholed.
	ln, err := listenTransparentTCP(ctx, cfg.ListenAddr)
	if err != nil {
		log.Fatalf("vproxyz: listen tcp %s: %v", cfg.ListenAddr, err)
	}
	defer ln.Close()

	listenPort := 0
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
		listenPort = tcpAddr.Port
	}
	localIPs := collectLocalIPs()

	var udpConn *net.UDPConn
	if cfg.UDPEnabled {
		udpConn, err = listenTransparentUDP(cfg.ListenAddr)
		if err != nil {
			log.Fatalf("vproxyz: listen udp %s: %v", cfg.ListenAddr, err)
		}
		defer udpConn.Close()
	}

	bypassEnabled := strings.TrimSpace(cfg.BypassCIDRFile) != ""
	sniffTCPEnabled := mode == ebpf.RuleModeAllowlist && domains.Len() > 0

	// 2. Load TC eBPF program & maps (unattached), populate CIDR rules first, then source whitelists.
	if err := ebpf.LoadTC(ebpf.TCConfig{
		Dev:             cfg.Dev,
		ProxyMark:       cfg.ProxyMark,
		RuleMode:        mode,
		AllowAllSources: allowAllSources,
		UDPEnabled:      cfg.UDPEnabled,
		BypassEnabled:   bypassEnabled,
		SniffTCPEnabled: sniffTCPEnabled,
		Verbose:         cfg.Verbose,
	}); err != nil {
		log.Fatalf("vproxyz: load tc: %v", err)
	}
	defer ebpf.CloseTC()

	if n, err := loadCIDRFile(cfg.BypassCIDRFile, ebpf.AddBypassCIDR); err != nil {
		log.Fatalf("vproxyz: load bypass_cidr_file: %v", err)
	} else if n > 0 {
		log.Printf("vproxyz: loaded %d bypass CIDRs from %s", n, cfg.BypassCIDRFile)
	}
	if n, err := loadCIDRFile(cfg.MatchCIDRFile, ebpf.AddMatchCIDR); err != nil {
		log.Fatalf("vproxyz: load match_cidr_file: %v", err)
	} else if n > 0 {
		log.Printf("vproxyz: loaded %d match CIDRs from %s", n, cfg.MatchCIDRFile)
	}
	for _, mac := range cfg.MacWhitelist {
		if err := ebpf.AddMacToWhitelist(mac); err != nil {
			log.Printf("vproxyz: skip mac %s: %v", mac, err)
		}
	}
	for _, ip := range cfg.IPWhitelist {
		if err := ebpf.AddIPToWhitelist(ip); err != nil {
			log.Printf("vproxyz: skip ip %s: %v", ip, err)
		}
	}

	// Optional built-in DNS Fake-IP server for domain-based TCP & UDP/QUIC routing.
	var fakeIPs *dns.FakeIPPool
	dialControl := markControl(cfg.BypassMark)
	if strings.TrimSpace(cfg.DNSListenAddr) != "" {
		fakeIPs, err = dns.NewFakeIPPool("198.18.0.0/15")
		if err != nil {
			log.Fatalf("vproxyz: init fake-ip pool: %v", err)
		}
		if _, err := dns.StartServer(ctx, dns.ServerConfig{
			ListenAddr:  cfg.DNSListenAddr,
			Upstream:    cfg.DNSUpstream,
			DialControl: dialControl,
			MatchDomain: domains.Match,
			Pool:        fakeIPs,
			Verbose:     cfg.Verbose,
		}); err != nil {
			log.Fatalf("vproxyz: start dns server: %v", err)
		}
		log.Printf("vproxyz: dns fake-ip server listening on %s (upstream=%s, domains=%d)",
			cfg.DNSListenAddr, cfg.DNSUpstream, domains.Len())
	}

	// 3. Start forwarding workers, then atomically attach TC filter as the final step.
	upstream := socks.NewSocks5Proxy(cfg.UpstreamSOCKS, "", "")
	router := &tcpRouter{
		upstream:    upstream,
		dialControl: dialControl,
		ruleMode:    mode,
		matchCIDRs:  matchCIDRList,
		domains:     domains,
		fakeIPs:     fakeIPs,
		listenPort:  listenPort,
		localIPs:    localIPs,
		verbose:     cfg.Verbose,
	}

	var nat *udpNAT
	if cfg.UDPEnabled && udpConn != nil {
		nat = newUDPNAT(upstream, dialControl, cfg.BypassMark, listenPort, localIPs, cfg.Verbose)
		nat.fakeIPs = fakeIPs
		defer nat.closeAll()
		go func() {
			<-ctx.Done()
			_ = udpConn.Close()
			nat.closeAll()
		}()
		go runUDP(ctx, udpConn, nat)
	}

	if err := ebpf.AttachTC(cfg.Dev); err != nil {
		log.Fatalf("vproxyz: attach tc on %s: %v", cfg.Dev, err)
	}

	log.Printf("vproxyz started: dev=%s listen=%s upstream=%s mark=0x%x rule_mode=%s all_sources=%v udp=%v bypass=%v domains=%d dns=%q",
		cfg.Dev, cfg.ListenAddr, cfg.UpstreamSOCKS, cfg.ProxyMark, cfg.RuleMode, allowAllSources, cfg.UDPEnabled, bypassEnabled, domains.Len(), cfg.DNSListenAddr)

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	var tcpWG sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				done := make(chan struct{})
				go func() {
					tcpWG.Wait()
					close(done)
				}()
				select {
				case <-done:
				case <-time.After(defaultShutdownGraceDelay):
				}
				return
			default:
				continue
			}
		}
		tcpWG.Add(1)
		go func(c net.Conn) {
			defer tcpWG.Done()
			router.handle(ctx, c)
		}(conn)
	}
}
