package sniff

import (
	"bytes"
	"io"
	"net"
	"strings"
	"time"
)

// DomainMatcher performs case-insensitive suffix matching on domain names.
// A rule "facebook.com" matches "facebook.com" and "www.facebook.com",
// but NOT "notfacebook.com".
type DomainMatcher struct {
	domains map[string]struct{}
}

// NewDomainMatcher returns an empty DomainMatcher.
func NewDomainMatcher() *DomainMatcher {
	return &DomainMatcher{domains: make(map[string]struct{})}
}

// Add inserts a domain rule into the matcher.
func (m *DomainMatcher) Add(domain string) {
	if m == nil {
		return
	}
	d := NormalizeDomain(domain)
	if d == "" {
		return
	}
	m.domains[d] = struct{}{}
}

// Len returns the number of unique domain rules loaded.
func (m *DomainMatcher) Len() int {
	if m == nil {
		return 0
	}
	return len(m.domains)
}

// Match reports whether host matches any exact or suffix rule in the matcher.
func (m *DomainMatcher) Match(host string) bool {
	if m == nil || len(m.domains) == 0 {
		return false
	}
	h := NormalizeDomain(host)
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

// PeekingConn replays already-read prefix bytes before reading from the underlying net.Conn.
type PeekingConn struct {
	net.Conn
	r io.Reader
}

func (p *PeekingConn) Read(b []byte) (int, error) {
	return p.r.Read(b)
}

// CloseWrite forwards TCP half-close to the underlying connection when supported.
func (p *PeekingConn) CloseWrite() error {
	if cw, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return p.Conn.Close()
}

// SniffConn peeks the initial bytes of conn to recover a TLS SNI or HTTP Host header.
// It always returns a net.Conn that transparently replays any peeked bytes.
func SniffConn(conn net.Conn, timeout time.Duration) (net.Conn, string) {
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
	wrapped := &PeekingConn{
		Conn: conn,
		r:    io.MultiReader(bytes.NewReader(peeked), conn),
	}

	if host := ExtractTLSSNI(peeked); host != "" {
		return wrapped, host
	}
	if host := ExtractHTTPHost(peeked); host != "" {
		return wrapped, host
	}
	return wrapped, ""
}
