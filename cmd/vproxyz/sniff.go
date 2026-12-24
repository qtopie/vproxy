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

func normalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimSuffix(d, ".")
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	return d
}

func (m *domainMatcher) Add(domain string) {
	if m == nil {
		return
	}
	d := normalizeDomain(domain)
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
	h := normalizeDomain(host)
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

	if host := extractTLSSNI(peeked); host != "" {
		return wrapped, host
	}
	if host := extractHTTPHost(peeked); host != "" {
		return wrapped, host
	}
	return wrapped, ""
}

// extractTLSSNI parses a TLS ClientHello record to extract the SNI server_name (type 0x0000).
func extractTLSSNI(data []byte) string {
	// TLS record header: type(1)=0x16 (Handshake), version(2), length(2)
	if len(data) < 5 || data[0] != 0x16 {
		return ""
	}
	recLen := int(data[3])<<8 | int(data[4])
	payload := data[5:]
	if recLen < len(payload) {
		payload = payload[:recLen]
	}
	// Handshake header: msg_type(1)=0x01 (ClientHello), length(3)
	if len(payload) < 4 || payload[0] != 0x01 {
		return ""
	}
	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	p := payload[4:]
	if hsLen < len(p) {
		p = p[:hsLen]
	}
	// ClientHello: legacy_version(2) + random(32)
	if len(p) < 34 {
		return ""
	}
	pos := 34
	// session_id
	if pos+1 > len(p) {
		return ""
	}
	pos += 1 + int(p[pos])
	// cipher_suites
	if pos+2 > len(p) {
		return ""
	}
	csLen := int(p[pos])<<8 | int(p[pos+1])
	pos += 2 + csLen
	// compression_methods
	if pos+1 > len(p) {
		return ""
	}
	pos += 1 + int(p[pos])
	// extensions length
	if pos+2 > len(p) {
		return ""
	}
	extLen := int(p[pos])<<8 | int(p[pos+1])
	pos += 2
	if pos+extLen > len(p) {
		extLen = len(p) - pos
	}
	end := pos + extLen
	for pos+4 <= end {
		extType := int(p[pos])<<8 | int(p[pos+1])
		eLen := int(p[pos+2])<<8 | int(p[pos+3])
		pos += 4
		if pos+eLen > end {
			return ""
		}
		if extType == 0 {
			// server_name_list length(2), name_type(1)=0, name_length(2), name
			ext := p[pos : pos+eLen]
			if len(ext) < 5 {
				return ""
			}
			listLen := int(ext[0])<<8 | int(ext[1])
			if 2+listLen > len(ext) {
				listLen = len(ext) - 2
			}
			spos := 2
			send := 2 + listLen
			for spos+3 <= send {
				nameType := ext[spos]
				nameLen := int(ext[spos+1])<<8 | int(ext[spos+2])
				spos += 3
				if spos+nameLen > send {
					return ""
				}
				if nameType == 0 && nameLen > 0 {
					return normalizeDomain(string(ext[spos : spos+nameLen]))
				}
				spos += nameLen
			}
			return ""
		}
		pos += eLen
	}
	return ""
}

// extractHTTPHost extracts the Host header from a plain HTTP/1.x request.
func extractHTTPHost(data []byte) string {
	// Require a plausible HTTP method prefix.
	methods := []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "}
	ok := false
	for _, m := range methods {
		if len(data) >= len(m) && string(data[:len(m)]) == m {
			ok = true
			break
		}
	}
	if !ok {
		return ""
	}
	lines := strings.Split(string(data), "\r\n")
	for _, line := range lines[1:] {
		if line == "" {
			break
		}
		if len(line) > 5 && strings.EqualFold(line[:5], "Host:") {
			val := strings.TrimSpace(line[5:])
			if host, _, err := net.SplitHostPort(val); err == nil {
				val = host
			}
			return normalizeDomain(val)
		}
	}
	return ""
}

// parseIPSetFile loads an optional list of CIDRs into a slice of *net.IPNet for user-space matching.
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
