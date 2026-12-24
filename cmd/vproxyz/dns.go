//go:build linux && !android

package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/qtopie/vproxy/internal/dns"
)

type dnsServer struct {
	conn     *net.UDPConn
	upstream string
	dialCtrl func(network, address string, c syscall.RawConn) error
	domains  *domainMatcher
	pool     *dns.FakeIPPool
	verbose  bool
}

func startDNSServer(ctx context.Context, listenAddr, upstream string, dialCtrl func(network, address string, c syscall.RawConn) error, domains *domainMatcher, pool *dns.FakeIPPool, verbose bool) (*dnsServer, error) {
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
	name, qtype, qclass, qend, err := dns.ParseQuestion(query)
	if err == nil && qclass == dns.ClassIN && s.domains.Match(name) {
		var ip net.IP
		if qtype == dns.TypeA {
			ip = s.pool.GetIP(name)
		}
		if s.verbose {
			log.Printf("vproxyz: dns fake-ip %s (qtype=%d) -> %v", name, qtype, ip)
		}
		resp := dns.BuildFakeIPResponse(query, qend, qtype, ip)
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
