//go:build linux && !android

package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	dnsTypeA    uint16 = 1
	dnsTypeAAAA uint16 = 28
	dnsClassIN  uint16 = 1

	// RFC 2544 benchmarking range used for Fake-IP allocation (198.18.0.0/15 = 131072 addresses).
	fakeIPBase uint32 = 0xC6120000 // 198.18.0.0
	fakeIPMask uint32 = 0xFFFE0000
	fakeIPSize uint32 = 0x00020000
)

// fakeIPPool maps matched domains to synthetic IPv4 addresses in 198.18.0.0/15.
// It uses zero external dependencies and caps memory by cycling over the pool.
type fakeIPPool struct {
	mu       sync.RWMutex
	next     uint32
	domToIP  map[string]uint32
	ipToDom  map[uint32]string
}

func newFakeIPPool() *fakeIPPool {
	return &fakeIPPool{
		next:    1, // skip 198.18.0.0 network address
		domToIP: make(map[string]uint32),
		ipToDom: make(map[uint32]string),
	}
}

func (p *fakeIPPool) Allocate(domain string) net.IP {
	d := normalizeDomain(domain)
	if d == "" {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if ipVal, ok := p.domToIP[d]; ok {
		return u32ToIPv4(ipVal)
	}
	// Reserve 1..fakeIPSize-2 (avoid .0.0 and 198.19.255.255).
	offset := p.next
	p.next++
	if p.next >= fakeIPSize-1 {
		p.next = 1
	}
	ipVal := fakeIPBase | offset
	if oldDom, exists := p.ipToDom[ipVal]; exists && oldDom != d {
		delete(p.domToIP, oldDom)
	}
	p.domToIP[d] = ipVal
	p.ipToDom[ipVal] = d
	return u32ToIPv4(ipVal)
}

func (p *fakeIPPool) Lookup(ip net.IP) (string, bool) {
	if p == nil || ip == nil {
		return "", false
	}
	v4 := ip.To4()
	if v4 == nil {
		return "", false
	}
	ipVal := binary.BigEndian.Uint32(v4)
	if (ipVal & fakeIPMask) != fakeIPBase {
		return "", false
	}
	p.mu.RLock()
	dom, ok := p.ipToDom[ipVal]
	p.mu.RUnlock()
	return dom, ok
}

func isFakeIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return (binary.BigEndian.Uint32(v4) & fakeIPMask) == fakeIPBase
}

func u32ToIPv4(v uint32) net.IP {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// parseDNSQuestion extracts the first question's QNAME, QTYPE, QCLASS, and end offset.
func parseDNSQuestion(msg []byte) (name string, qtype, qclass uint16, qend int, err error) {
	if len(msg) < 12 {
		return "", 0, 0, 0, fmt.Errorf("dns message too short: %d", len(msg))
	}
	qdcount := binary.BigEndian.Uint16(msg[4:6])
	if qdcount == 0 {
		return "", 0, 0, 0, fmt.Errorf("dns query has zero questions")
	}
	pos := 12
	var labels []string
	for {
		if pos >= len(msg) {
			return "", 0, 0, 0, fmt.Errorf("truncated dns qname")
		}
		l := int(msg[pos])
		pos++
		if l == 0 {
			break
		}
		if l > 63 || pos+l > len(msg) {
			return "", 0, 0, 0, fmt.Errorf("invalid dns label length %d", l)
		}
		labels = append(labels, string(msg[pos:pos+l]))
		pos += l
	}
	if pos+4 > len(msg) {
		return "", 0, 0, 0, fmt.Errorf("truncated dns qtype/qclass")
	}
	qtype = binary.BigEndian.Uint16(msg[pos : pos+2])
	qclass = binary.BigEndian.Uint16(msg[pos+2 : pos+4])
	qend = pos + 4
	return normalizeDomain(strings.Join(labels, ".")), qtype, qclass, qend, nil
}

// buildFakeIPResponse constructs a minimal RFC 1035 response for an A (returns fakeIP)
// or AAAA / other query (returns empty NOERROR to steer clients to Fake-IP IPv4).
func buildFakeIPResponse(query []byte, qend int, qtype uint16, fakeIP net.IP) []byte {
	question := query[12:qend]
	hasAnswer := qtype == dnsTypeA && fakeIP != nil && fakeIP.To4() != nil

	respLen := 12 + len(question)
	if hasAnswer {
		respLen += 16 // compression ptr(2) + type(2) + class(2) + ttl(4) + rdlen(2) + ipv4(4)
	}
	resp := make([]byte, respLen)
	// Transaction ID
	copy(resp[0:2], query[0:2])
	// Flags: QR=1, Opcode=0, RD=copied, RA=1, RCODE=0
	resp[2] = 0x81 | (query[2] & 0x01)
	resp[3] = 0x80
	// QDCOUNT=1
	binary.BigEndian.PutUint16(resp[4:6], 1)
	// ANCOUNT
	if hasAnswer {
		binary.BigEndian.PutUint16(resp[6:8], 1)
	}
	// Question section
	copy(resp[12:12+len(question)], question)
	if hasAnswer {
		off := 12 + len(question)
		// Name pointer to offset 12 (0xC00C)
		binary.BigEndian.PutUint16(resp[off:off+2], 0xC00C)
		binary.BigEndian.PutUint16(resp[off+2:off+4], dnsTypeA)
		binary.BigEndian.PutUint16(resp[off+4:off+6], dnsClassIN)
		binary.BigEndian.PutUint32(resp[off+6:off+10], 30) // TTL 30s
		binary.BigEndian.PutUint16(resp[off+10:off+12], 4)
		copy(resp[off+12:off+16], fakeIP.To4())
	}
	return resp
}

type dnsServer struct {
	conn     *net.UDPConn
	upstream string
	dialCtrl func(network, address string, c syscall.RawConn) error
	domains  *domainMatcher
	pool     *fakeIPPool
	verbose  bool
}

func startDNSServer(ctx context.Context, listenAddr, upstream string, dialCtrl func(network, address string, c syscall.RawConn) error, domains *domainMatcher, pool *fakeIPPool, verbose bool) (*dnsServer, error) {
	if strings.TrimSpace(upstream) == "" {
		return nil, fmt.Errorf("dns_upstream must not be empty when dns_listen_addr is set")
	}
	if _, _, err := net.SplitHostPort(upstream); err != nil {
		return nil, fmt.Errorf("invalid dns_upstream %q: %w", upstream, err)
	}
	pc, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		pc, err = net.ListenPacket("udp4", listenAddr)
		if err != nil {
			return nil, fmt.Errorf("listen dns %s: %w", listenAddr, err)
		}
	}
	s := &dnsServer{
		conn:     pc.(*net.UDPConn),
		upstream: upstream,
		dialCtrl: dialCtrl,
		domains:  domains,
		pool:     pool,
		verbose:  verbose,
	}
	go func() {
		<-ctx.Done()
		_ = s.conn.Close()
	}()
	go s.serve(ctx)
	return s, nil
}

func (s *dnsServer) serve(ctx context.Context) {
	buf := make([]byte, 4096)
	for {
		n, clientAddr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				continue
			}
		}
		query := make([]byte, n)
		copy(query, buf[:n])
		go s.handleQuery(ctx, clientAddr, query)
	}
}

func (s *dnsServer) handleQuery(ctx context.Context, clientAddr *net.UDPAddr, query []byte) {
	name, qtype, qclass, qend, err := parseDNSQuestion(query)
	if err == nil && qclass == dnsClassIN && s.domains.Match(name) {
		var ip net.IP
		if qtype == dnsTypeA {
			ip = s.pool.Allocate(name)
		}
		if s.verbose {
			log.Printf("vproxyz: dns fake-ip %s (qtype=%d) -> %v", name, qtype, ip)
		}
		resp := buildFakeIPResponse(query, qend, qtype, ip)
		_, _ = s.conn.WriteToUDP(resp, clientAddr)
		return
	}
	s.forwardUpstream(ctx, clientAddr, query)
}

func (s *dnsServer) forwardUpstream(ctx context.Context, clientAddr *net.UDPAddr, query []byte) {
	d := &net.Dialer{
		Timeout: 3 * time.Second,
		Control: s.dialCtrl,
	}
	upConn, err := d.DialContext(ctx, "udp", s.upstream)
	if err != nil {
		if s.verbose {
			log.Printf("vproxyz: dns upstream dial %s failed: %v", s.upstream, err)
		}
		return
	}
	defer upConn.Close()
	_ = upConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := upConn.Write(query); err != nil {
		return
	}
	resp := make([]byte, 4096)
	rn, err := upConn.Read(resp)
	if err != nil || rn <= 0 {
		return
	}
	_, _ = s.conn.WriteToUDP(resp[:rn], clientAddr)
}
