package internal

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"bytes"
	"crypto/tls"
	"io"
	"mime"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/qtopie/vproxy/internal/dns"
	"github.com/qtopie/vproxy/internal/mitm"
	"github.com/qtopie/vproxy/proxy/driver"
	"github.com/qtopie/vproxy/proxy/ebpf"
	"github.com/qtopie/vproxy/proxy/tproxy"
	"github.com/qtopie/vproxy/socks"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// PeekingConn is a net.Conn that allows peeking into the initial bytes.
type PeekingConn struct {
	net.Conn
	peeked []byte
	reader io.Reader
}

func NewPeekingConn(conn net.Conn) *PeekingConn {
	return &PeekingConn{
		Conn:   conn,
		reader: conn,
	}
}

func (c *PeekingConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (c *PeekingConn) Peek(n int) ([]byte, error) {
	if len(c.peeked) >= n {
		return c.peeked[:n], nil
	}
	buf := make([]byte, n-len(c.peeked))
	read, err := io.ReadFull(c.Conn, buf)
	if read > 0 {
		c.peeked = append(c.peeked, buf[:read]...)
		// Update reader to read from peeked buffer first, then underlying conn
		c.reader = io.MultiReader(bytes.NewReader(c.peeked), c.Conn)
	}
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	if len(c.peeked) < n {
		return c.peeked, io.ErrUnexpectedEOF
	}
	return c.peeked[:n], nil
}

func sniffSNI(conn *PeekingConn) (string, error) {
	// TLS ClientHello sniffing logic
	header, err := conn.Peek(5)
	if err != nil {
		return "", err
	}
	if header[0] != 22 {
		return "", fmt.Errorf("not a TLS handshake")
	}

	length := int(header[3])<<8 | int(header[4])
	if length > 8192 {
		return "", fmt.Errorf("TLS record too large")
	}

	payload, err := conn.Peek(5 + length)
	if err != nil {
		return "", err
	}

	return extractSNIFromPayload(payload[5:])
}

func extractSNIFromPayload(payload []byte) (string, error) {
	if len(payload) < 42 {
		return "", fmt.Errorf("payload too short")
	}
	if payload[0] != 1 {
		return "", fmt.Errorf("not a ClientHello message")
	}

	sessionIDLen := int(payload[38])
	offset := 39 + sessionIDLen

	if offset+2 > len(payload) {
		return "", fmt.Errorf("invalid ClientHello")
	}
	cipherSuitesLen := int(payload[offset])<<8 | int(payload[offset+1])
	offset += 2 + cipherSuitesLen

	if offset+1 > len(payload) {
		return "", fmt.Errorf("invalid ClientHello")
	}
	compressionMethodsLen := int(payload[offset])
	offset += 1 + compressionMethodsLen

	if offset+2 > len(payload) {
		return "", fmt.Errorf("no extensions")
	}
	extensionsLen := int(payload[offset])<<8 | int(payload[offset+1])
	offset += 2

	end := offset + extensionsLen
	if end > len(payload) {
		end = len(payload)
	}

	for offset+4 <= end {
		extType := int(payload[offset])<<8 | int(payload[offset+1])
		extLen := int(payload[offset+2])<<8 | int(payload[offset+3])
		offset += 4

		if extType == 0 { // Server Name Indication
			if extLen >= 5 && offset+5 <= end {
				nameLen := int(payload[offset+3])<<8 | int(payload[offset+4])
				if offset+5+nameLen <= end {
					return string(payload[offset+5 : offset+5+nameLen]), nil
				}
			}
			break
		}
		offset += extLen
	}
	return "", fmt.Errorf("SNI not found")
}

type ProxyHandler struct {
	sm             *ServerManager
	rm             *RuleManager
	SocksPort      int
	HttpPort       int
	TransPort      int
	WebPort        int
	DialTimeout    time.Duration
	DialRetryCount int
	socksLn        net.Listener
	httpLn         net.Listener
	transLn        net.Listener
	transUDPLn     *net.UDPConn
	udpSessions    sync.Map
	udpDropLog     udpDropLog
	ebpfResult     *ebpf.LoadResult
	BypassNodes    []string
	rewriteEngine  *RewriteEngine
	driver         driver.InterceptDriver
	inspector      driver.ProcessInspector
	relayDetector  driver.RelayDetector
}

// SetRewriteEngine sets the L7 HTTP/HTTPS request rewriting engine.
func (ph *ProxyHandler) SetRewriteEngine(re *RewriteEngine) {
	ph.rewriteEngine = re
}

// SetEbpfResult sets the eBPF load result containing maps for orig dst lookup.
func (ph *ProxyHandler) SetEbpfResult(r *ebpf.LoadResult) {
	ph.ebpfResult = r
}

// SetBypassNodes updates the list of node addresses or prefixes to bypass from TUN routing.
func (ph *ProxyHandler) SetBypassNodes(nodes []string) {
	ph.BypassNodes = nodes
}

// NewProxyHandler constructs a ProxyHandler. Exported to allow callers in other packages
// to create the handler without accessing internal fields directly.
func NewProxyHandler(sm *ServerManager, rm *RuleManager, socksPort, httpPort, transPort, webPort int) *ProxyHandler {
	var servers []string
	if sm != nil {
		servers = sm.GetServers()
	}
	return &ProxyHandler{
		sm:             sm,
		rm:             rm,
		SocksPort:      socksPort,
		HttpPort:       httpPort,
		TransPort:      transPort,
		WebPort:        webPort,
		DialTimeout:    5000 * time.Millisecond, // Default 5 seconds
		DialRetryCount: 3,                       // Default 3 attempts
		inspector:      driver.NewProcessInspector(),
		relayDetector:  driver.NewRelayDetector(servers),
	}
}

// UpdateServers updates the upstream server list used by the handler's server manager.
func (ph *ProxyHandler) UpdateServers(upstreams []string) {
	if ph.sm != nil {
		ph.sm.UpdateServers(upstreams)
	}
}

// UpdateRules replaces the rule manager with a new one built from the rules string.
func (ph *ProxyHandler) UpdateRules(rules []string, directDNS bool) {
	ph.rm = NewRuleManager(rules)
	ph.rm.SetDirectDNS(directDNS)
}

func (ph *ProxyHandler) hasLocalUpstream() bool {
	if ph.sm == nil {
		return false
	}
	for _, server := range ph.sm.GetServers() {
		if u, err := url.Parse(server); err == nil && isLoopbackUpstream(u.Hostname()) {
			return true
		}
	}
	return false
}

func (ph *ProxyHandler) isLocalRelay(process string, pid int) bool {
	if pid <= 0 || ph.sm == nil {
		return false
	}
	for _, server := range ph.sm.GetServers() {
		u, err := url.Parse(server)
		if err != nil || !isLoopbackUpstream(u.Hostname()) {
			continue
		}
		portStr := u.Port()
		if portStr == "" {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			continue
		}
		relayPath, relayPID, err := tproxy.GetProcessNameByPort(port)
		if err == nil {
			if relayPID > 0 && pid == relayPID {
				return true
			}
			if relayPath != "" && process != "" && (relayPath == process || strings.EqualFold(filepath.Base(relayPath), filepath.Base(process))) {
				return true
			}
		}
	}
	return false
}

func (ph *ProxyHandler) isForwardedRelay(conn net.Conn, isFakeIP bool, pid int) bool {
	if isFakeIP || pid > 0 || !ph.hasLocalUpstream() {
		return false
	}
	type remoteAddrIface interface {
		RemoteAddr() net.Addr
	}
	c, ok := conn.(remoteAddrIface)
	if !ok || c.RemoteAddr() == nil {
		return false
	}
	var srcIP net.IP
	switch a := c.RemoteAddr().(type) {
	case *net.TCPAddr:
		srcIP = a.IP
	case *net.UDPAddr:
		srcIP = a.IP
	}
	if srcIP == nil {
		return false
	}
	// Native Windows applications sending packets into Wintun have source IP 198.18.0.1.
	// Packets forwarded from WSL2 (Hyper-V virtual switch) or virtual machines have their guest/virtual IP (e.g. 172.x.x.x).
	// If the source IP is not 198.18.0.1 and is private, or if pid == 0 (no host socket entry), this connection
	// represents forwarded traffic from an external virtual subsystem that must be routed directly via physical NIC.
	if !srcIP.Equal(net.ParseIP("198.18.0.1")) && srcIP.IsPrivate() {
		return true
	}
	return pid == 0
}

func (ph *ProxyHandler) needsProcessMetadata() bool {
	return (ph.rm != nil && ph.rm.HasProcessMetadataRules()) || ph.hasLocalUpstream()
}

func (ph *ProxyHandler) StartSocks() error {
	if ph.socksLn != nil {
		return nil
	}
	if ph.SocksPort <= 0 {
		return nil
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", ph.SocksPort))
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
	}
	ph.socksLn = ln
	ph.SocksPort = ln.Addr().(*net.TCPAddr).Port
	go ph.serveSocks(ln)
	return nil
}

func (ph *ProxyHandler) StartHTTP() error {
	if ph.httpLn != nil {
		return nil
	}
	if ph.HttpPort < 0 {
		return nil
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", ph.HttpPort))
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
	}
	ph.httpLn = ln
	ph.HttpPort = ln.Addr().(*net.TCPAddr).Port
	go ph.serveHTTP(ln)
	return nil
}

func (ph *ProxyHandler) StartTransparent() error {
	if ph.transLn != nil {
		return nil
	}

	SetDialerControl(tproxy.GetDialerControl())
	_ = dns.InitGlobalPool("198.18.0.0/15")

	if ph.driver == nil {
		var servers []string
		if ph.sm != nil {
			servers = ph.sm.GetServers()
		}
		cfg := driver.DriverConfig{
			TransPort:   ph.TransPort,
			HttpPort:    ph.HttpPort,
			SocksPort:   ph.SocksPort,
			WebPort:     ph.WebPort,
			Servers:     servers,
			BypassNodes: ph.BypassNodes,
			IsTUN:       os.Getenv("VP_USE_TUN") == "1",
		}
		ph.driver = driver.NewDriver(cfg)
	}

	// For drivers using dedicated routing/interfaces (TUN / PF)
	if ph.driver.Name() == "windows-wintun" || ph.driver.Name() == "darwin-pf" || ph.driver.Name() == "linux-tun" {
		if ph.driver.Name() == "windows-wintun" && ph.sm != nil {
			for _, upstream := range ph.sm.GetServers() {
				if u, err := url.Parse(upstream); err == nil && isLoopbackUpstream(u.Hostname()) {
					Warnf("[TUN/W] Loopback upstream %s delegates remote dialing to another process; its outbound sockets may be captured by the /1 TUN routes unless configured in bypass_nodes", upstream)
				}
			}
		}
		go func() {
			err := ph.driver.Start(context.Background(), func(conn net.Conn, target string) {
				defer conn.Close()
				ph.forward(conn, target)
			}, func(conn net.Conn, target string) {
				ph.handleUDP(context.Background(), conn, target)
			})
			if err != nil {
				log.Printf("Failed to start transparent driver (%s): %v", ph.driver.Name(), err)
			}
		}()
		return nil
	}
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", ph.TransPort))
	if err != nil {
		Infof("Transparent proxy port %d is already in use, binding to a free port instead...", ph.TransPort)
		ln, err = net.Listen("tcp", ":0")
		if err != nil {
			return err
		}
	}
	ph.transLn = ln
	ph.TransPort = ln.Addr().(*net.TCPAddr).Port
	Infof("Transparent TCP proxy listening on %d (mode: redirect)", ph.TransPort)
	go ph.serveTransparent(ln)

	udpLn, err := tproxy.ListenUDPTransparent(ph.TransPort)
	if err != nil {
		log.Printf("Failed to listen transparent UDP on %d: %v", ph.TransPort, err)
	} else {
		ph.transUDPLn = udpLn
		go ph.serveTransparentUDP(udpLn)
	}

	return nil
}

func isLoopbackUpstream(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

func (ph *ProxyHandler) handleUDP(ctx context.Context, local net.Conn, target string) {
	// Restore domain from Fake-IP if necessary
	isFakeIP := false
	if dns.GlobalPool != nil {
		host, port, err := net.SplitHostPort(target)
		if err == nil {
			ip := net.ParseIP(host)
			if ip != nil && dns.GlobalPool.IsFakeIP(ip) {
				domain := dns.GlobalPool.GetDomain(ip)
				if domain != "" {
					target = net.JoinHostPort(domain, port)
					isFakeIP = true
					log.Printf("[TUN] Restored UDP Fake-IP %s -> %s", host, domain)
				}
			}
		}
	}

	defer local.Close()
	process := ""
	pid := 0
	if ph.needsProcessMetadata() && ph.inspector != nil {
		process, pid, _ = ph.inspector.GetProcessNameByConn(local)
	}

	if ph.relayDetector != nil && ph.relayDetector.IsForwardedRelay(local, isFakeIP, pid) {
		Debugf("[UDP] Detected forwarded UDP connection from virtual subsystem %s targeting %s (no host PID); routing DIRECT to prevent loop", local.RemoteAddr(), target)
		d := net.Dialer{
			Timeout: 5 * time.Second,
			Control: GetDialerControl(),
		}
		directConn, err := d.Dial("udp", target)
		if err != nil {
			Errorf("[UDP] Failed to dial direct for %s: %v", target, err)
			return
		}
		defer directConn.Close()
		done := make(chan struct{})
		go func() {
			io.Copy(directConn, local)
			close(done)
		}()
		io.Copy(local, directConn)
		<-done
		return
	}

	upstream, err := ph.dialTargetUDP(target, process, pid)
	if err != nil {
		Errorf("[UDP] Failed to dial upstream for %s: %v", target, err)
		return
	}
	defer upstream.Close()

	done := make(chan struct{})
	go func() {
		io.Copy(upstream, local)
		close(done)
	}()
	io.Copy(local, upstream)
	<-done
}

func (ph *ProxyHandler) Stop() {
	if ph.socksLn != nil {
		ph.socksLn.Close()
		ph.socksLn = nil
	}
	if ph.httpLn != nil {
		ph.httpLn.Close()
		ph.httpLn = nil
	}
	if ph.transLn != nil {
		ph.transLn.Close()
		ph.transLn = nil
	}
	if ph.transUDPLn != nil {
		ph.transUDPLn.Close()
		ph.transUDPLn = nil
	}
}

func (ph *ProxyHandler) serveSocks(ln net.Listener) {
	if ln == nil {
		return
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			tgt, _, err := socks.Handshake(conn)
			if err != nil {
				return
			}

			traceID := fmt.Sprintf("conn-%04d", atomic.AddUint64(&traceCounter, 1))
			ctx := context.WithValue(context.Background(), traceKey{}, traceID)
			ctx = context.WithValue(ctx, startTimeKey{}, time.Now())
			TraceInfof(ctx, "[SOCKS5] Accepted connection from %s targeting %s", conn.RemoteAddr(), tgt.String())

			rc, err := ph.dialTarget(tgt.String(), "", 0)
			if err != nil {
				TraceErrorf(ctx, "[SOCKS5] Failed to connect to target %s: %v", tgt.String(), err)
				socks.WriteReply(conn, socks.ErrConnectionRefused, nil)
				return
			}
			defer rc.Close()

			if err := socks.WriteReply(conn, socks.Error(0), nil); err != nil {
				TraceErrorf(ctx, "[SOCKS5] Failed to write handshake reply: %v", err)
				return
			}

			TraceInfof(ctx, "[SOCKS5] Successfully established tunnel to target %s", tgt.String())
			err = Relay(ctx, rc, conn)
			if err != nil {
				TraceErrorf(ctx, "[SOCKS5] Tunnel closed with error: %v", err)
			} else {
				TraceInfof(ctx, "[SOCKS5] Tunnel closed cleanly")
			}
		}(conn)
	}
}

func (ph *ProxyHandler) serveTransparent(ln net.Listener) {
	if ln == nil {
		return
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			var target string
			var err error
			if ph.ebpfResult != nil && ph.ebpfResult.TCPOrigDst != nil {
				if origAddr, errLookup := ebpf.LookupTCPOrigDst(ph.ebpfResult.TCPOrigDst, conn); errLookup == nil {
					target = origAddr.String()
					Debugf("[Transparent] Resolved original DST from eBPF map: %s", target)
				} else {
					target, err = tproxy.GetOriginalDst(conn)
					if err == nil {
						Debugf("[Transparent] Resolved original DST from SO_ORIGINAL_DST: %s", target)
					}
				}
			} else {
				target, err = tproxy.GetOriginalDst(conn)
				if err == nil {
					Debugf("[Transparent] Resolved original DST from SO_ORIGINAL_DST: %s", target)
				}
			}
			if err != nil {
				log.Printf("[Transparent] Failed to get original destination from %s: %v", conn.RemoteAddr(), err)
				return
			}
			// In Linux eBPF cgroup mode, only processes launched via `vproxy <cmd>` enter
			// this listener, so override FINAL,DIRECT -> PROXY while preserving explicit rules.
			ph.forwardWithOptions(conn, target, ph.ebpfResult != nil)
		}(conn)
	}
}

// udpDropLog throttles transparent-UDP drop diagnostics so that a producer whose
// datagrams cannot be attributed cannot flood the log.
type udpDropLog struct {
	last atomic.Int64 // unix nanoseconds of the last emitted diagnostic
}

// allow reports whether a diagnostic may be emitted now, keeping at most one
// message per interval. Safe for concurrent use.
func (l *udpDropLog) allow(now time.Time, interval time.Duration) bool {
	for {
		prev := l.last.Load()
		if now.UnixNano()-prev < int64(interval) {
			return false
		}
		if l.last.CompareAndSwap(prev, now.UnixNano()) {
			return true
		}
	}
}

// resolveUDPTarget decides the real destination of a transparently intercepted UDP
// datagram.
//
// In eBPF mode the cgroup hook fires on connect()/sendmsg() and stores the real
// destination in udp_orig_dst, then rewrites the address to 127.0.0.1:TransPort.
// When the map lookup succeeds (first datagram of a new send) we use that value.
// When it misses (subsequent datagrams on an already-connected socket, e.g. QUIC
// multiplexing multiple streams over one UDP socket) the cgroup hook does not fire
// again, so the cmsg reports 127.0.0.1:TransPort — the rewritten address.
// We fall back to cmsg in that case; isSelfProxyTarget() will detect and drop the
// self-addressed datagram safely.
//
// In iptables TPROXY mode the kernel preserves the real destination in the cmsg, so
// the cmsg value is always authoritative and the map path is not used.
func resolveUDPTarget(ebpfMode bool, cmsgDst, ebpfDst *net.UDPAddr, lookupErr error) (*net.UDPAddr, bool) {
	if ebpfMode && lookupErr == nil && ebpfDst != nil {
		// Map hit: use the real destination recorded by the cgroup hook.
		return ebpfDst, true
	}
	// Map miss (eBPF) or TPROXY mode: fall back to cmsg.
	// In eBPF mode isSelfProxyTarget() will catch the 127.0.0.1:TransPort case.
	if cmsgDst == nil {
		return nil, false
	}
	return cmsgDst, true
}

// isSelfProxyTarget reports whether dst points back at vproxy's own transparent
// listener, which would otherwise create a proxy-to-proxy self-loop.
// Loopback destinations are bypassed by the redirect hooks, so a genuine target can
// never be a loopback address on the transparent port.
func (ph *ProxyHandler) isSelfProxyTarget(dst *net.UDPAddr) bool {
	return dst != nil && dst.Port == ph.TransPort && dst.IP.IsLoopback()
}

func (ph *ProxyHandler) serveTransparentUDP(ln *net.UDPConn) {
	if ln == nil {
		return
	}
	buf := make([]byte, 65535)
	oob := make([]byte, 1024)
	for {
		n, src, dst, err := tproxy.ReadFromUDPWithOrigDst(ln, buf, oob)
		if err != nil {
			return
		}
		ebpfMode := ph.ebpfResult != nil && ph.ebpfResult.UDPOrigDst != nil
		var ebpfDst *net.UDPAddr
		var lookupErr error
		if ebpfMode {
			ebpfDst, lookupErr = ebpf.LookupUDPOrigDst(ph.ebpfResult.UDPOrigDst, src)
		}
		dst, ok := resolveUDPTarget(ebpfMode, dst, ebpfDst, lookupErr)
		if !ok {
			if ph.udpDropLog.allow(time.Now(), 5*time.Second) {
				Warnf("[UDP] Dropped datagram from %s: original destination unavailable (eBPF orig-dst lookup miss)", src.String())
			}
			continue
		}
		if ph.isSelfProxyTarget(dst) {
			if ph.udpDropLog.allow(time.Now(), 5*time.Second) {
				Warnf("[UDP] Dropped datagram from %s: resolved target %s is vproxy's own listener (loopback)", src.String(), dst.String())
			}
			continue
		}

		// Intercept DNS (port 53) and respond with Fake-IP via unified DNSHijacker
		if dst.Port == 53 {
			if resp, domain, handled := dns.HijackPacket(buf[:n]); handled {
				spoofConn, err := tproxy.DialUDPTransparent(dst)
				if err == nil {
					spoofConn.WriteToUDP(resp, src)
					spoofConn.Close()
					Debugf("[UDP] Intercepted DNS query for %s -> returned Fake-IP to %s", domain, src.String())
					continue
				}
			}
		}

		sessionKey := src.String() + "|" + dst.String()
		session, loaded := ph.udpSessions.Load(sessionKey)
		var upstream net.Conn
		if !loaded {
			process := ""
			pid := 0
			if ph.needsProcessMetadata() && ph.inspector != nil {
				process, pid, _ = ph.inspector.GetProcessNameByPort(src.Port)
			}
			Infof("[UDP] Intercepted new UDP session from %s (Process: %s, PID: %d) targeting %s", src.String(), process, pid, dst.String())
			upstream, err = ph.dialTargetUDP(dst.String(), process, pid)
			if err != nil {
				Errorf("[UDP] Failed to dial upstream UDP for %s: %v", dst.String(), err)
				continue
			}

			spoofConn, err := tproxy.DialUDPTransparent(dst)
			if err != nil {
				Errorf("[UDP] Failed to create spoofing UDP socket for %s: %v", dst.String(), err)
				upstream.Close()
				continue
			}

			ph.udpSessions.Store(sessionKey, upstream)

			go func(srcAddr *net.UDPAddr, up net.Conn, spoof *net.UDPConn, key string) {
				defer up.Close()
				defer spoof.Close()
				defer ph.udpSessions.Delete(key)

				relayBuf := make([]byte, 65535)
				for {
					up.SetReadDeadline(time.Now().Add(5 * time.Minute))
					rn, rerr := up.Read(relayBuf)
					if rerr != nil {
						return
					}
					Debugf("[UDP] Relayed %d bytes from %s to client %s", rn, dst.String(), srcAddr.String())
					spoof.WriteToUDP(relayBuf[:rn], srcAddr)
				}
			}(src, upstream, spoofConn, sessionKey)

			session = upstream
		} else {
			upstream = session.(net.Conn)
		}

		Debugf("[UDP] Relayed %d bytes from client %s to %s", n, src.String(), dst.String())
		upstream.Write(buf[:n])
	}
}

type peekedConn struct {
	*bufio.Reader
	net.Conn
}

func (c *peekedConn) Read(p []byte) (n int, err error) {
	return c.Reader.Read(p)
}

var traceCounter uint64

const wrapperProxyAuthHeader = "Basic dnByb3h5LXdyYXBwZXI6MQ==" // base64("vproxy-wrapper:1")

func isWrapperProxyRequest(req *http.Request) bool {
	if req == nil {
		return false
	}
	isWrapper := false
	if req.Header.Get("X-Vproxy-Wrapper") == "1" {
		req.Header.Del("X-Vproxy-Wrapper")
		isWrapper = true
	}
	if req.Header.Get("Proxy-Authorization") == wrapperProxyAuthHeader {
		req.Header.Del("Proxy-Authorization")
		isWrapper = true
	}
	return isWrapper
}

func resolveForwardAction(rm *RuleManager, host string, port int, process string, pid int, forceProxyOnFinal bool) (RuleAction, string) {
	if rm == nil {
		if forceProxyOnFinal {
			return ActionProxy, "FINAL"
		}
		return ActionDirect, "FINAL"
	}
	action, targetRule, isFinal := rm.MatchContextWithFinal(MatchContext{Host: host, Port: port, Process: process, PID: pid})
	if forceProxyOnFinal && action == ActionDirect && isFinal {
		return ActionProxy, "FINAL"
	}
	return action, targetRule
}

func (ph *ProxyHandler) serveHTTP(ln net.Listener) {
	if ln == nil {
		return
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()

			reader := bufio.NewReader(conn)
			req, err := http.ReadRequest(reader)
			if err != nil {
				return
			}

			process := ""
			pid := 0
			if ph.needsProcessMetadata() && ph.inspector != nil {
				process, pid, _ = ph.inspector.GetProcessNameByConn(conn)
			}

			hostOnly := req.Host
			if h, _, err := net.SplitHostPort(req.Host); err == nil {
				hostOnly = h
			}
			isWrapper := isWrapperProxyRequest(req)

			// 1. Plain HTTP proxy request (e.g. GET http://... or GET /...)
			if req.Method != http.MethodConnect {
				fullURL := req.URL.String()
				if !strings.Contains(fullURL, "://") {
					fullURL = fmt.Sprintf("http://%s%s", req.Host, req.URL.RequestURI())
				}
				if ph.rewriteEngine != nil {
					if rwRes, ok := ph.rewriteEngine.Match(fullURL, hostOnly); ok {
						if rwRes.Action == RewriteActionMock {
							ph.serveLocalFile(conn, rwRes.LocalFile)
							return
						} else if rwRes.Action == RewriteActionProxy && rwRes.TargetURL != "" {
							ph.forwardRewriteRequest(conn, req, rwRes.TargetURL, hostOnly, fullURL, time.Now())
							return
						}
					}
				}
				// SPEC-BLOCK-005 §4.5: Reject blocked plain HTTP requests with 403.
				plainAction, _ := ph.rm.MatchContext(MatchContext{Host: hostOnly, Process: process, PID: pid})
				if plainAction == ActionBlock {
					log.Printf("[BLOCK] HTTP request rejected: %s -> %s (process: %s)", conn.RemoteAddr(), req.Host, process)
					res := &http.Response{
						StatusCode: http.StatusForbidden,
						ProtoMajor: 1, ProtoMinor: 1,
						Header: http.Header{"X-Block-Reason": []string{"policy"}, "Content-Length": []string{"0"}, "Connection": []string{"close"}},
					}
					res.Write(conn)
					return
				}
				ph.forwardPlainHTTPRequestWithOptions(conn, req, hostOnly, process, pid, isWrapper)
				return
			}

			action, _ := ph.rm.MatchContext(MatchContext{Host: hostOnly, Process: process, PID: pid})
			isRewriteHost := ph.rewriteEngine != nil && ph.rewriteEngine.IsInterceptHost(hostOnly)

			// SPEC-BLOCK-005 §4.4: Reject blocked CONNECT with HTTP 403.
			if action == ActionBlock {
				log.Printf("[BLOCK] HTTP CONNECT rejected: %s -> %s (process: %s)", conn.RemoteAddr(), req.Host, process)
				fmt.Fprintf(conn, "HTTP/1.1 403 Forbidden\r\nX-Block-Reason: policy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				return
			}

			// 2. HTTPS CONNECT Tunnel (MITM when explicitly intercepted, mapped, or in rewrite rules)
			if action == ActionIntercept || action == ActionMap || isRewriteHost {
				// Establish TLS connection with the target server if not a dedicated rewrite host
				var serverConn net.Conn
				if !isRewriteHost {
					if sTLS, err := ph.dialTargetTLS(req.Host, process, pid); err == nil && sTLS != nil {
						serverConn = sTLS
					}
				}

				// Respond 200 OK to the client to establish tunnel
				_, err = fmt.Fprintf(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				if err != nil {
					if !isNilConn(serverConn) {
						serverConn.Close()
					}
					return
				}

				// Get dynamic cert for the host signed by our Root CA
				leafCert, err := mitm.GetCertificateForHost(req.Host)
				if err != nil {
					log.Printf("MITM: failed to generate cert for %s: %v", req.Host, err)
					if !isNilConn(serverConn) {
						serverConn.Close()
					}
					return
				}

				clientBuffered := &peekedConn{Reader: reader, Conn: conn}
				clientTLS := tls.Server(clientBuffered, &tls.Config{
					Certificates: []tls.Certificate{leafCert},
					NextProtos:   []string{"http/1.1"}, // Force HTTP/1.1 to simplify parsing
				})

				// Handle deep HTTP tracing and rewriting
				ph.handlePlainHTTP(clientTLS, serverConn, req.Host)
				return
			}

			// 3. Normal CONNECT Tunnel
			_, err = fmt.Fprintf(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
			if err != nil {
				return
			}

			clientBuffered := &peekedConn{Reader: reader, Conn: conn}
			ph.forwardWithOptions(clientBuffered, req.Host, isWrapper)
		}(conn)
	}
}

func isNilConn(c net.Conn) bool {
	if c == nil {
		return true
	}
	if tc, ok := c.(*tls.Conn); ok && tc == nil {
		return true
	}
	return false
}

func (ph *ProxyHandler) handlePlainHTTP(client, server net.Conn, host string) {
	defer client.Close()
	if !isNilConn(server) {
		defer server.Close()
	}

	clientReader := bufio.NewReader(client)
	var serverReader *bufio.Reader
	if !isNilConn(server) {
		serverReader = bufio.NewReader(server)
	}

	// Try reading the first request
	req, err := http.ReadRequest(clientReader)
	if err != nil {
		if !isNilConn(server) {
			// Fallback to relaying raw bytes
			bufferedBytes, _ := clientReader.Peek(clientReader.Buffered())
			if len(bufferedBytes) > 0 {
				server.Write(bufferedBytes)
			}
			Relay(context.Background(), server, client)
		}
		return
	}

	for {
		startTime := time.Now()

		hostOnly := host
		displayHost := host
		if h, p, err := net.SplitHostPort(host); err == nil {
			hostOnly = h
			if p == "443" || p == "80" {
				displayHost = h
			}
		}
		fullURL := fmt.Sprintf("https://%s%s", displayHost, req.URL.RequestURI())

		// 1. Check L7 RewriteEngine rules
		if ph.rewriteEngine != nil {
			if rwRes, ok := ph.rewriteEngine.Match(fullURL, hostOnly); ok {
				if rwRes.Action == RewriteActionMock {
					ph.serveLocalFile(client, rwRes.LocalFile)

					traceID := fmt.Sprintf("mock-%04d", atomic.AddUint64(&traceCounter, 1))
					PublishTrace(&TraceEntry{
						ID:           traceID,
						Timestamp:    startTime,
						Method:       req.Method,
						URL:          fullURL,
						Path:         req.URL.Path,
						Host:         host,
						RequestProto: req.Proto,
						StatusCode:   200,
						RespHeaders:  http.Header{"X-VProxy-Mock": []string{rwRes.LocalFile}},
						RespBody:     fmt.Sprintf("[Mocked Local File: %s]", rwRes.LocalFile),
						LatencyMs:    float64(time.Since(startTime).Nanoseconds()) / 1e6,
					})

					req, err = http.ReadRequest(clientReader)
					if err != nil {
						return
					}
					continue
				} else if rwRes.Action == RewriteActionProxy && rwRes.TargetURL != "" {
					ph.forwardRewriteRequest(client, req, rwRes.TargetURL, host, fullURL, startTime)

					req, err = http.ReadRequest(clientReader)
					if err != nil {
						return
					}
					continue
				}
			}
		}

		// 2. Check legacy Whistle-like Mapping from rules
		action, target := ph.rm.MatchURL(fullURL)
		if action == ActionMap && strings.HasPrefix(target, "file://") {
			localPath := strings.TrimPrefix(target, "file://")
			ph.serveLocalFile(client, localPath)

			// Record trace for the hijacked request
			traceID := fmt.Sprintf("map-%04d", atomic.AddUint64(&traceCounter, 1))
			PublishTrace(&TraceEntry{
				ID:           traceID,
				Timestamp:    startTime,
				Method:       req.Method,
				URL:          fullURL,
				Path:         req.URL.Path,
				Host:         host,
				RequestProto: req.Proto,
				StatusCode:   200,
				RespHeaders:  http.Header{"X-VProxy-Map": []string{localPath}},
				RespBody:     fmt.Sprintf("[Mapped to Local File: %s]", localPath),
				LatencyMs:    float64(time.Since(startTime).Nanoseconds()) / 1e6,
			})

			// Wait for next request on the same connection
			req, err = http.ReadRequest(clientReader)
			if err != nil {
				return
			}
			continue
		}

		if isNilConn(server) {
			res := http.Response{StatusCode: http.StatusBadGateway, ProtoMajor: 1, ProtoMinor: 1}
			res.Write(client)
			return
		}

		var reqBodyBytes []byte
		if req.Body != nil {
			reqBodyBytes, _ = io.ReadAll(req.Body)
			req.Body = io.NopCloser(bytes.NewBuffer(reqBodyBytes))
		}

		err = req.Write(server)
		if err != nil {
			log.Printf("MITM: Failed to write request to server: %v", err)
			return
		}

		resp, err := http.ReadResponse(serverReader, req)
		if err != nil {
			log.Printf("MITM: Failed to read response from server: %v", err)
			return
		}

		latency := time.Since(startTime)

		var respBodyBytes []byte
		if resp.Body != nil {
			respBodyBytes, _ = io.ReadAll(resp.Body)
			resp.Body = io.NopCloser(bytes.NewBuffer(respBodyBytes))
		}

		// Populate and publish structured TraceEntry
		traceID := fmt.Sprintf("trace-%04d", atomic.AddUint64(&traceCounter, 1))
		entry := TraceEntry{
			ID:           traceID,
			Timestamp:    startTime,
			Method:       req.Method,
			URL:          fullURL,
			Path:         req.URL.Path,
			Host:         host,
			RequestProto: req.Proto,
			ReqHeaders:   req.Header,
			ReqBody:      ProcessBody(reqBodyBytes),
			StatusCode:   resp.StatusCode,
			RespHeaders:  resp.Header,
			RespBody:     ProcessBody(respBodyBytes),
			LatencyMs:    float64(latency.Nanoseconds()) / 1e6, // convert ns to ms
		}
		PublishTrace(&entry)

		err = resp.Write(client)
		if err != nil {
			return
		}

		// Read next request
		req, err = http.ReadRequest(clientReader)
		if err != nil {
			return
		}
	}
}

func (ph *ProxyHandler) serveLocalFile(conn net.Conn, path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		log.Printf("MAP: failed to read local file %s: %v", path, err)
		res := http.Response{
			StatusCode: 404,
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header:     make(http.Header),
			Body:       io.NopCloser(bytes.NewBufferString("Local file not found by vproxy")),
		}
		res.Header.Set("Content-Type", "text/plain")
		res.Write(conn)
		return
	}

	contentType := mime.TypeByExtension(filepath.Ext(path))
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	header := make(http.Header)
	header.Set("Content-Type", contentType)
	header.Set("Content-Length", strconv.Itoa(len(data)))
	header.Set("Access-Control-Allow-Origin", "*")
	header.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS, PUT, DELETE, PATCH")
	header.Set("Access-Control-Allow-Headers", "*")
	header.Set("Server", "vproxy-mitm")

	res := http.Response{
		Status:     "200 OK",
		StatusCode: 200,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     header,
		Body:       io.NopCloser(bytes.NewBuffer(data)),
	}
	res.Write(conn)
}

func (ph *ProxyHandler) forwardRewriteRequest(client net.Conn, req *http.Request, targetURL, origHost, origFullURL string, startTime time.Time) {
	targetU, err := url.Parse(targetURL)
	if err != nil {
		log.Printf("Rewrite: invalid target URL %s: %v", targetURL, err)
		res := http.Response{StatusCode: http.StatusBadGateway, ProtoMajor: 1, ProtoMinor: 1}
		res.Write(client)
		return
	}

	var reqBodyBytes []byte
	if req.Body != nil {
		reqBodyBytes, _ = io.ReadAll(req.Body)
	}

	outReq, err := http.NewRequest(req.Method, targetURL, bytes.NewReader(reqBodyBytes))
	if err != nil {
		log.Printf("Rewrite: failed to create outbound request: %v", err)
		res := http.Response{StatusCode: http.StatusBadGateway, ProtoMajor: 1, ProtoMinor: 1}
		res.Write(client)
		return
	}

	outReq.Header = req.Header.Clone()
	outReq.Header.Set("X-Forwarded-Proto", "https")
	outReq.Header.Set("X-Forwarded-Host", origHost)
	outReq.Host = targetU.Host

	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout: 10 * time.Second,
		}).DialContext,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		log.Printf("Rewrite: failed to forward request to %s: %v", targetURL, err)
		res := http.Response{StatusCode: http.StatusBadGateway, ProtoMajor: 1, ProtoMinor: 1}
		res.Write(client)
		return
	}
	defer resp.Body.Close()

	var respBodyBytes []byte
	if resp.Body != nil {
		respBodyBytes, _ = io.ReadAll(resp.Body)
	}

	latency := time.Since(startTime)
	traceID := fmt.Sprintf("rw-%04d", atomic.AddUint64(&traceCounter, 1))
	PublishTrace(&TraceEntry{
		ID:           traceID,
		Timestamp:    startTime,
		Method:       req.Method,
		URL:          origFullURL,
		Path:         req.URL.Path,
		Host:         origHost,
		RequestProto: req.Proto,
		ReqHeaders:   req.Header,
		ReqBody:      ProcessBody(reqBodyBytes),
		StatusCode:   resp.StatusCode,
		RespHeaders:  resp.Header,
		RespBody:     ProcessBody(respBodyBytes),
		LatencyMs:    float64(latency.Nanoseconds()) / 1e6,
	})

	resp.Body = io.NopCloser(bytes.NewBuffer(respBodyBytes))
	_ = resp.Write(client)
}

func (ph *ProxyHandler) forwardPlainHTTPRequest(client net.Conn, req *http.Request, hostOnly string, process string, pid int) {
	ph.forwardPlainHTTPRequestWithOptions(client, req, hostOnly, process, pid, false)
}

func (ph *ProxyHandler) forwardPlainHTTPRequestWithOptions(client net.Conn, req *http.Request, hostOnly string, process string, pid int, forceProxyOnFinal bool) {
	target := req.Host
	if !strings.Contains(target, ":") {
		target = net.JoinHostPort(target, "80")
	}
	serverConn, err := ph.dialTargetWithOptions(target, process, pid, forceProxyOnFinal)
	if err != nil {
		res := http.Response{StatusCode: http.StatusBadGateway, ProtoMajor: 1, ProtoMinor: 1}
		res.Write(client)
		return
	}
	defer serverConn.Close()

	if err := req.Write(serverConn); err != nil {
		return
	}
	serverReader := bufio.NewReader(serverConn)
	resp, err := http.ReadResponse(serverReader, req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	_ = resp.Write(client)
}

func (ph *ProxyHandler) dialTargetTLS(target string, process string, pid int) (*tls.Conn, error) {
	if !strings.Contains(target, ":") {
		target = net.JoinHostPort(target, "443")
	}
	conn, err := ph.dialTarget(target, process, pid)
	if err != nil {
		return nil, err
	}

	host, _, _ := net.SplitHostPort(target)
	insecure := false
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		insecure = true
	}

	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: insecure,
		NextProtos:         []string{"http/1.1"},
	})

	if err := tlsConn.Handshake(); err != nil {
		conn.Close()
		return nil, err
	}

	return tlsConn, nil
}

func (ph *ProxyHandler) dialTarget(target string, process string, pid int) (net.Conn, error) {
	return ph.dialTargetWithOptions(target, process, pid, false)
}

func (ph *ProxyHandler) dialTargetWithOptions(target string, process string, pid int, forceProxyOnFinal bool) (net.Conn, error) {
	if ph.isLocalRelay(process, pid) {
		Debugf("[Dial] Target %s initiated by local relay process %s (PID: %d), routing directly to avoid loop", target, process, pid)
		return ph.dialDirect(target)
	}
	host, portStr, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(portStr)
	action, _ := resolveForwardAction(ph.rm, host, port, process, pid, forceProxyOnFinal)
	if action == ActionDirect {
		Debugf("[Dial] Target %s matches DIRECT rule, dialing directly", target)
		return ph.dialDirect(target)
	}
	// SPEC-BLOCK-005 §4.2: Reject blocked connections.
	if action == ActionBlock {
		log.Printf("[BLOCK] TCP dial rejected: %s (process: %s)", target, process)
		return nil, fmt.Errorf("BLOCK: connection to %s rejected by policy", target)
	}

	retryCount := ph.DialRetryCount
	if retryCount <= 0 {
		retryCount = 3
	}
	dialTimeout := ph.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 5 * time.Second
	}

	var rc net.Conn
	var lastErr error

	for attempt := 1; attempt <= retryCount; attempt++ {
		upstreamURL := ph.sm.GetBestServer()
		if upstreamURL == "" {
			servers := ph.sm.GetServers()
			for _, s := range servers {
				if !ph.sm.IsSelfUpstream(s) {
					upstreamURL = s
					break
				}
			}
			if upstreamURL != "" {
				Debugf("[Dial] No verified upstream, falling back to first configured: %s (attempt %d/%d)", upstreamURL, attempt, retryCount)
			} else {
				return nil, fmt.Errorf("no upstream servers configured")
			}
		} else {
			Debugf("[Dial] Routing %s through upstream: %s (attempt %d/%d)", target, upstreamURL, attempt, retryCount)
		}

		u, err := url.Parse(upstreamURL)
		if err != nil {
			return nil, err
		}

		switch u.Scheme {
		case "socks5":
			p := socks.NewSocks5Proxy(u.Host, "", "")
			rc, err = p.DialTCP(context.Background(), target, dialTimeout, GetDialerControl())
		case "http":
			rc, err = dialHTTPWithTimeout(u.Host, target, dialTimeout)
		default:
			return nil, fmt.Errorf("unsupported upstream scheme: %s", u.Scheme)
		}

		if err == nil {
			ph.sm.ReportSuccess(upstreamURL)
			return rc, nil
		}

		Debugf("[Dial] Attempt %d/%d to %s failed: %v", attempt, retryCount, upstreamURL, err)
		ph.sm.ReportFailure(upstreamURL)
		lastErr = err

		if attempt < retryCount {
			time.Sleep(100 * time.Millisecond)
		}
	}

	return nil, fmt.Errorf("all TCP dial attempts failed, last error: %w", lastErr)
}

func (ph *ProxyHandler) dialTargetUDP(target string, process string, pid int) (net.Conn, error) {
	host, portStr, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(portStr)

	dialTimeout := ph.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 5 * time.Second
	}
	dialRetryCount := ph.DialRetryCount
	if dialRetryCount <= 0 {
		dialRetryCount = 3
	}

	if ph.isLocalRelay(process, pid) {
		Debugf("[Dial UDP] Target %s initiated by local relay process %s (PID: %d), routing directly to avoid loop", target, process, pid)
		d := net.Dialer{
			Timeout: dialTimeout,
			Control: GetDialerControl(),
		}
		return d.Dial("udp", target)
	}

	action, _ := ph.rm.MatchContext(MatchContext{Host: host, Port: port, Process: process, PID: pid})
	if action == ActionDirect {
		// Just dial directly for UDP bypassing proxy

		d := net.Dialer{
			Timeout: dialTimeout,
			Control: GetDialerControl(),
		}
		return d.Dial("udp", target)
	}
	// SPEC-BLOCK-005 §4.3: Reject blocked UDP connections.
	if action == ActionBlock {
		log.Printf("[BLOCK] UDP dial rejected: %s (process: %s)", target, process)
		return nil, fmt.Errorf("BLOCK: UDP to %s rejected by policy", target)
	}

	var rc net.Conn
	var lastErr error

	for attempt := 1; attempt <= dialRetryCount; attempt++ {
		upstreamURL := ph.sm.GetBestServer()
		if upstreamURL == "" {
			servers := ph.sm.GetServers()
			if len(servers) > 0 {
				upstreamURL = servers[0]
			} else {
				return nil, fmt.Errorf("no upstream servers configured")
			}
		}

		u, err := url.Parse(upstreamURL)
		if err != nil {
			return nil, err
		}

		switch u.Scheme {
		case "socks5":
			p := socks.NewSocks5Proxy(u.Host, "", "")
			rc, err = p.DialUDP(context.Background(), target, dialTimeout, GetDialerControl())
		default:
			return nil, fmt.Errorf("unsupported upstream scheme for UDP: %s", u.Scheme)
		}

		if err == nil {
			ph.sm.ReportSuccess(upstreamURL)
			return rc, nil
		}

		Debugf("[Dial UDP] Attempt %d/%d to %s failed: %v", attempt, dialRetryCount, upstreamURL, err)
		ph.sm.ReportFailure(upstreamURL)
		lastErr = err

		if attempt < dialRetryCount {
			time.Sleep(100 * time.Millisecond)
		}
	}

	return nil, fmt.Errorf("all UDP dial attempts failed, last error: %w", lastErr)
}

func (ph *ProxyHandler) forward(conn net.Conn, target string) {
	ph.forwardWithOptions(conn, target, false)
}

func (ph *ProxyHandler) forwardWithOptions(conn net.Conn, target string, forceProxyOnFinal bool) {
	// Restore domain from Fake-IP if necessary
	isFakeIP := false
	if dns.GlobalPool != nil {
		host, port, err := net.SplitHostPort(target)
		if err == nil {
			ip := net.ParseIP(host)
			if ip != nil && dns.GlobalPool.IsFakeIP(ip) {
				domain := dns.GlobalPool.GetDomain(ip)
				if domain != "" {
					target = net.JoinHostPort(domain, port)
					isFakeIP = true
					log.Printf("[TUN] Restored Fake-IP %s -> %s", host, domain)
				}
			}
		}
	}

	// For transparent proxy without Fake-IP or when it failed to resolve via Fake-IP, try SNI sniffing for HTTPS
	host, port, _ := net.SplitHostPort(target)
	if net.ParseIP(host) != nil && port == "443" {
		conn = NewPeekingConn(conn)
		peekingConn := conn.(*PeekingConn)
		if domain, err := sniffSNI(peekingConn); err == nil && domain != "" {
			target = net.JoinHostPort(domain, port)
			host = domain
			log.Printf("[TUN] Restored domain via SNI sniffing %s -> %s", host, domain)
		}
	}

	process := ""
	pid := 0
	if ph.needsProcessMetadata() && ph.inspector != nil {
		process, pid, _ = ph.inspector.GetProcessNameByConn(conn)
	}

	traceID := fmt.Sprintf("conn-%04d", atomic.AddUint64(&traceCounter, 1))
	ctx := context.WithValue(context.Background(), traceKey{}, traceID)
	ctx = context.WithValue(ctx, startTimeKey{}, time.Now())

	tracer := GetOtelTracer()
	var sessionSpan trace.Span
	if IsOtelActive() {
		clientIP := ""
		clientPort := 0
		if remoteAddr := conn.RemoteAddr(); remoteAddr != nil {
			if h, p, err := net.SplitHostPort(remoteAddr.String()); err == nil {
				clientIP = h
				clientPort, _ = strconv.Atoi(p)
			} else {
				clientIP = remoteAddr.String()
			}
		}

		targetHost, targetPortStr, _ := net.SplitHostPort(target)
		targetPort, _ := strconv.Atoi(targetPortStr)

		attrs := []attribute.KeyValue{
			attribute.String("net.transport", "tcp"),
			attribute.String("client.address", clientIP),
			attribute.Int("client.port", clientPort),
			attribute.String("destination.address", targetHost),
			attribute.Int("destination.port", targetPort),
		}
		if pid > 0 {
			attrs = append(attrs, attribute.Int("process.pid", pid))
		}
		if process != "" {
			attrs = append(attrs, attribute.String("process.executable.name", process))
		}

		ctx, sessionSpan = tracer.Start(ctx, "vproxy.session",
			trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(attrs...),
		)
		defer sessionSpan.End()
	}

	if process != "" {
		TraceInfof(ctx, "Accepted connection from %s (Process: %s, PID: %d) targeting %s", conn.RemoteAddr(), process, pid, target)
	} else {
		TraceInfof(ctx, "Accepted connection from %s targeting %s", conn.RemoteAddr(), target)
	}

	// Loop detection: prevent vproxy from connecting to itself.
	// For TUN/GVisor, target == LocalAddr is expected behavior, so we only check this for REDIRECT/eBPF modes.
	if target == conn.LocalAddr().String() && !tproxy.IsTUNConn(conn) {
		TraceErrorf(ctx, "Loop detected: target is the same as local address %s, dropping connection", target)
		if sessionSpan != nil {
			sessionSpan.SetStatus(codes.Error, "loop detected")
		}
		return
	}

	isRewriteHost := ph.rewriteEngine != nil && ph.rewriteEngine.IsInterceptHost(host)
	isInterceptAction := false
	var matchedRuleType, matchedRuleAction string
	var forwardAction RuleAction
	if ph.rm != nil || forceProxyOnFinal {
		pInt, _ := strconv.Atoi(port)
		action, targetRule := resolveForwardAction(ph.rm, host, pInt, process, pid, forceProxyOnFinal)
		forwardAction = action
		isInterceptAction = (action == ActionIntercept || action == ActionMap)
		matchedRuleAction = action.String()
		matchedRuleType = targetRule
	}

	// SPEC-BLOCK-005 §4.1: Silently close blocked TUN/transparent connections.
	if forwardAction == ActionBlock {
		TraceInfof(ctx, "[BLOCK] Rejected connection from %s to %s (process: %s)", conn.RemoteAddr(), target, process)
		if sessionSpan != nil {
			sessionSpan.SetStatus(codes.Error, "blocked by policy")
		}
		conn.Close()
		return
	}


	if IsOtelActive() && sessionSpan != nil {
		_, routeSpan := tracer.Start(ctx, "vproxy.route",
			trace.WithSpanKind(trace.SpanKindInternal),
			trace.WithAttributes(
				attribute.String("rule.type", matchedRuleType),
				attribute.String("rule.action", matchedRuleAction),
				attribute.String("dns.resolved_host", host),
			),
		)
		routeSpan.End()
	}

	if port == "443" && (isRewriteHost || isInterceptAction) {
		leafCert, err := mitm.GetCertificateForHost(host)
		if err == nil {
			clientTLS := tls.Server(conn, &tls.Config{
				Certificates: []tls.Certificate{leafCert},
				NextProtos:   []string{"http/1.1"},
			})
			serverTLS, _ := ph.dialTargetTLS(target, process, pid)
			ph.handlePlainHTTP(clientTLS, serverTLS, host)
			return
		}
	} else if port == "80" && (isRewriteHost || isInterceptAction) {
		serverPlain, _ := ph.dialTarget(target, process, pid)
		ph.handlePlainHTTP(conn, serverPlain, host)
		return
	}

	if ph.relayDetector != nil && ph.relayDetector.IsForwardedRelay(conn, isFakeIP, pid) {
		TraceInfof(ctx, "[TUN/W] Detected non-FakeIP outbound connection without host PID from %s targeting %s; routing DIRECT via physical interface to prevent loop", conn.RemoteAddr(), target)
		rc, err := ph.dialDirect(target)
		if err != nil {
			TraceErrorf(ctx, "Failed to connect directly to %s: %v", target, err)
			if sessionSpan != nil {
				sessionSpan.RecordError(err)
				sessionSpan.SetStatus(codes.Error, err.Error())
			}
			return
		}
		defer rc.Close()
		TraceInfof(ctx, "Successfully established direct bypass tunnel to target %s", target)
		_ = Relay(ctx, rc, conn)
		return
	}

	var dialSpan trace.Span
	if IsOtelActive() && sessionSpan != nil {
		_, dialSpan = tracer.Start(ctx, "vproxy.upstream_dial",
			trace.WithSpanKind(trace.SpanKindClient),
			trace.WithAttributes(
				attribute.String("upstream.target", target),
			),
		)
	}

	rc, err := ph.dialTargetWithOptions(target, process, pid, forceProxyOnFinal)
	if err != nil {
		if dialSpan != nil {
			dialSpan.RecordError(err)
			dialSpan.SetStatus(codes.Error, err.Error())
			dialSpan.End()
		}
		if sessionSpan != nil {
			sessionSpan.RecordError(err)
			sessionSpan.SetStatus(codes.Error, err.Error())
		}
		TraceErrorf(ctx, "Failed to connect to target %s: %v", target, err)
		return
	}
	if dialSpan != nil {
		dialSpan.SetStatus(codes.Ok, "connected")
		dialSpan.End()
	}
	defer rc.Close()

	TraceInfof(ctx, "Successfully established tunnel to target %s", target)

	var relaySpan trace.Span
	relayStartTime := time.Now()
	if IsOtelActive() && sessionSpan != nil {
		_, relaySpan = tracer.Start(ctx, "vproxy.relay",
			trace.WithSpanKind(trace.SpanKindInternal),
		)
	}

	bytesSent, bytesRcvd, relayErr := RelayWithStats(ctx, rc, conn)
	if relaySpan != nil {
		relaySpan.SetAttributes(
			attribute.Int64("traffic.bytes_sent", bytesSent),
			attribute.Int64("traffic.bytes_received", bytesRcvd),
			attribute.Int64("duration_ms", time.Since(relayStartTime).Milliseconds()),
		)
		if relayErr != nil {
			relaySpan.RecordError(relayErr)
			relaySpan.SetStatus(codes.Error, relayErr.Error())
		} else {
			relaySpan.SetStatus(codes.Ok, "closed cleanly")
		}
		relaySpan.End()
	}

	if relayErr != nil {
		TraceErrorf(ctx, "Tunnel closed with error: %v", relayErr)
		if sessionSpan != nil {
			sessionSpan.RecordError(relayErr)
			sessionSpan.SetStatus(codes.Error, relayErr.Error())
		}
	} else {
		TraceInfof(ctx, "Tunnel closed cleanly")
		if sessionSpan != nil {
			sessionSpan.SetStatus(codes.Ok, "session completed")
		}
	}
}

// (Socks dialing is provided by the socks package.)
func dialHTTPWithTimeout(proxyAddr, target string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{
		Timeout: timeout,
		Control: GetDialerControl(),
	}
	conn, err := d.Dial("tcp", proxyAddr)
	if err != nil {
		return nil, err
	}

	// Set read/write deadline for HTTP CONNECT handshake
	conn.SetDeadline(time.Now().Add(timeout))

	// Create a buffered reader to read the response headers
	br := bufio.NewReader(conn)
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode != 200 {
		conn.Close()
		return nil, fmt.Errorf("HTTP proxy error: %s", resp.Status)
	}

	// Reset the deadline so normal connection operations are not timed out!
	conn.SetDeadline(time.Time{})

	// Return a wrapped connection that includes any data already read into the buffer
	Debugf("[Dial] Established HTTP CONNECT tunnel to %s via %s (buffered: %d bytes)", target, proxyAddr, br.Buffered())
	return &peekedConn{Reader: br, Conn: conn}, nil
}

func (ph *ProxyHandler) dialDirect(target string) (net.Conn, error) {
	host, port, splitErr := net.SplitHostPort(target)
	if splitErr == nil {
		domain := ""
		ip := net.ParseIP(host)
		if ip != nil && dns.GlobalPool != nil && dns.GlobalPool.IsFakeIP(ip) {
			domain = dns.GlobalPool.GetDomain(ip)
		} else if ip == nil {
			domain = host
		}

		if domain != "" && (runtime.GOOS == "windows" || runtime.GOOS == "linux") {
			r := &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
					d := net.Dialer{
						Timeout: 2 * time.Second,
						Control: GetDialerControl(),
					}
					return d.DialContext(ctx, "udp", "223.5.5.5:53")
				},
			}
			if ips, err := r.LookupIP(context.Background(), "ip4", domain); err == nil && len(ips) > 0 {
				target = net.JoinHostPort(ips[0].String(), port)
			} else {
				target = net.JoinHostPort(domain, port)
			}
		} else if domain != "" {
			target = net.JoinHostPort(domain, port)
		}
	}

	retryCount := ph.DialRetryCount
	if retryCount <= 0 {
		retryCount = 3
	}
	dialTimeout := ph.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 5 * time.Second
	}

	var rc net.Conn
	var lastErr error
	for attempt := 1; attempt <= retryCount; attempt++ {
		d := net.Dialer{
			Timeout: dialTimeout,
			Control: GetDialerControl(),
		}
		rc, lastErr = d.Dial("tcp", target)
		if lastErr == nil {
			return rc, nil
		}
		Debugf("[Dial] Direct dial attempt %d/%d to %s failed: %v", attempt, retryCount, target, lastErr)
		if attempt < retryCount {
			time.Sleep(100 * time.Millisecond)
		}
	}
	return nil, lastErr
}
