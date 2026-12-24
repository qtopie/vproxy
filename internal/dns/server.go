package dns

import (
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"syscall"
	"time"
)

// ServerConfig configures the lightweight Fake-IP forwarding UDP DNS server.
type ServerConfig struct {
	ListenAddr  string
	Upstream    string
	DialControl func(network, address string, c syscall.RawConn) error
	MatchDomain func(domain string) bool
	Pool        *FakeIPPool
	Verbose     bool
}

// Server serves UDP DNS queries, synthesizing Fake-IP responses for matched domains
// and forwarding all other queries to an upstream DNS server.
type Server struct {
	conn     *net.UDPConn
	upstream string
	dialCtrl func(network, address string, c syscall.RawConn) error
	match    func(domain string) bool
	pool     *FakeIPPool
	verbose  bool
}

// StartServer binds the UDP DNS listener and serves queries until ctx is cancelled.
func StartServer(ctx context.Context, cfg ServerConfig) (*Server, error) {
	if strings.TrimSpace(cfg.Upstream) == "" {
		return nil, fmt.Errorf("dns upstream must not be empty")
	}
	if _, _, err := net.SplitHostPort(cfg.Upstream); err != nil {
		return nil, fmt.Errorf("invalid dns upstream %q: %w", cfg.Upstream, err)
	}
	if cfg.Pool == nil {
		return nil, fmt.Errorf("dns fake-ip pool must not be nil")
	}
	pc, err := net.ListenPacket("udp", cfg.ListenAddr)
	if err != nil {
		pc, err = net.ListenPacket("udp4", cfg.ListenAddr)
		if err != nil {
			return nil, fmt.Errorf("listen dns %s: %w", cfg.ListenAddr, err)
		}
	}
	s := &Server{
		conn:     pc.(*net.UDPConn),
		upstream: cfg.Upstream,
		dialCtrl: cfg.DialControl,
		match:    cfg.MatchDomain,
		pool:     cfg.Pool,
		verbose:  cfg.Verbose,
	}
	go func() {
		<-ctx.Done()
		_ = s.conn.Close()
	}()
	go s.serve(ctx)
	return s, nil
}

// Addr returns the bound local address of the DNS server.
func (s *Server) Addr() net.Addr {
	return s.conn.LocalAddr()
}

func (s *Server) serve(ctx context.Context) {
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

func (s *Server) handleQuery(ctx context.Context, clientAddr *net.UDPAddr, query []byte) {
	name, qtype, qclass, qend, err := ParseQuestion(query)
	if err == nil && qclass == ClassIN && s.match != nil && s.match(name) {
		var ip net.IP
		if qtype == TypeA {
			ip = s.pool.GetIP(name)
		}
		if s.verbose {
			log.Printf("dns: fake-ip %s (qtype=%d) -> %v", name, qtype, ip)
		}
		resp := BuildFakeIPResponse(query, qend, qtype, ip)
		_, _ = s.conn.WriteToUDP(resp, clientAddr)
		return
	}
	s.forwardUpstream(ctx, clientAddr, query)
}

func (s *Server) forwardUpstream(ctx context.Context, clientAddr *net.UDPAddr, query []byte) {
	d := &net.Dialer{
		Timeout: 3 * time.Second,
		Control: s.dialCtrl,
	}
	upConn, err := d.DialContext(ctx, "udp", s.upstream)
	if err != nil {
		if s.verbose {
			log.Printf("dns: upstream dial %s failed: %v", s.upstream, err)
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
