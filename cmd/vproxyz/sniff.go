//go:build linux && !android

package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/qtopie/vproxy/proxy/sniff"
)

// domainMatcher performs case-insensitive suffix matching on domain names.
// A rule "facebook.com" matches "facebook.com" and "www.facebook.com",
// but NOT "notfacebook.com".
type domainMatcher struct {
	domains map[string]struct{}
}

func newDomainMatcher() *domainMatcher {
	return &domainMatcher{domains: make(map[string]struct{})}
}

func (m *domainMatcher) Add(domain string) {
	if m == nil {
		return
	}
	d := sniff.NormalizeDomain(domain)
	if d == "" {
		return
	}
	m.domains[d] = struct{}{}
}

func (m *domainMatcher) Len() int {
	if m == nil {
		return 0
	}
	return len(m.domains)
}

func (m *domainMatcher) Match(host string) bool {
	if m == nil || len(m.domains) == 0 {
		return false
	}
	h := sniff.NormalizeDomain(host)
	if h == "" {
		return false
	}
	if _, ok := m.domains[h]; ok {
		return true
	}
	for {
		idx := strings.IndexByte(h, '.')
		if idx < 0 || idx+1 >= len(h) {
			return false
		}
		h = h[idx+1:]
		if _, ok := m.domains[h]; ok {
			return true
		}
	}
}

func loadDomainFile(path string) (*domainMatcher, error) {
	m := newDomainMatcher()
	if strings.TrimSpace(path) == "" {
		return m, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m.Add(line)
	}
	return m, sc.Err()
}

// peekingConn replays already-read prefix bytes before reading from the underlying net.Conn.
type peekingConn struct {
	net.Conn
	r io.Reader
}

func (p *peekingConn) Read(b []byte) (int, error) {
	return p.r.Read(b)
}

func (p *peekingConn) CloseWrite() error {
	if cw, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return p.Conn.Close()
}

// sniffDomain peeks the initial bytes of conn to recover a TLS SNI or HTTP Host header.
// It always returns a wrapped net.Conn that replays the peeked bytes transparently.
func sniffDomain(conn net.Conn, timeout time.Duration) (net.Conn, string) {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	_ = conn.SetReadDeadline(time.Time{})

	if n <= 0 {
		return conn, ""
	}
	peeked := buf[:n]
	wrapped := &peekingConn{
		Conn: conn,
		r:    io.MultiReader(bytes.NewReader(peeked), conn),
	}

	if host := sniff.ExtractTLSSNI(peeked); host != "" {
		return wrapped, host
	}
	if host := sniff.ExtractHTTPHost(peeked); host != "" {
		return wrapped, host
	}
	return wrapped, ""
}

// parseCIDRListFile loads an optional list of CIDRs into a slice of *net.IPNet for user-space matching.
func parseCIDRListFile(path string) ([]*net.IPNet, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var nets []*net.IPNet
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(line)
		if err != nil {
			return nil, fmt.Errorf("invalid cidr %q in %s: %w", line, path, err)
		}
		nets = append(nets, ipNet)
	}
	return nets, sc.Err()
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
