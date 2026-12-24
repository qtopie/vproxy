//go:build linux && !android

package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/qtopie/vproxy/internal/dns"
	"github.com/qtopie/vproxy/proxy/ebpf"
	"github.com/qtopie/vproxy/proxy/sniff"
	"github.com/qtopie/vproxy/socks"
)

func TestParseRuleMode_AllFourModes(t *testing.T) {
	cases := []struct {
		in      string
		want    uint8
		wantErr bool
	}{
		{"", ebpf.RuleModeAll, false},
		{"all", ebpf.RuleModeAll, false},
		{"proxy", ebpf.RuleModeAll, false},
		{"direct", ebpf.RuleModeDirect, false},
		{"bypass", ebpf.RuleModeBypass, false},
		{"allowlist", ebpf.RuleModeAllowlist, false},
		{"bogus", 0, true},
	}
	for _, tc := range cases {
		got, err := parseRuleMode(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("parseRuleMode(%q) err=%v wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("parseRuleMode(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestConfig_ShouldAllowAllSources(t *testing.T) {
	if !(&Config{}).shouldAllowAllSources() {
		t.Error("expected empty whitelists to allow all sources by default")
	}
	if (&Config{MacWhitelist: []string{"aa:bb:cc:dd:ee:ff"}}).shouldAllowAllSources() {
		t.Error("expected non-empty mac_whitelist to restrict sources")
	}
	if (&Config{IPWhitelist: []string{"192.168.1.10"}}).shouldAllowAllSources() {
		t.Error("expected non-empty ip_whitelist to restrict sources")
	}
	if !(&Config{AllSources: true, IPWhitelist: []string{"192.168.1.10"}}).shouldAllowAllSources() {
		t.Error("expected explicit all_sources=true to allow all sources")
	}
}

func TestDomainMatcher(t *testing.T) {
	m := sniff.NewDomainMatcher()
	m.Add("facebook.com")
	m.Add("*.claude.ai")
	m.Add("openai.com.")

	tests := []struct {
		host string
		want bool
	}{
		{"facebook.com", true},
		{"www.facebook.com", true},
		{"WWW.FACEBOOK.COM.", true},
		{"notfacebook.com", false},
		{"claude.ai", true},
		{"api.claude.ai", true},
		{"codex.openai.com", true},
		{"google.com", false},
	}
	for _, tc := range tests {
		if got := m.Match(tc.host); got != tc.want {
			t.Errorf("Match(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func buildTLSClientHello(serverName string) []byte {
	nameBytes := []byte(serverName)
	// SNI extension payload
	sniEntry := make([]byte, 3+len(nameBytes))
	sniEntry[0] = 0x00 // host_name
	binary.BigEndian.PutUint16(sniEntry[1:3], uint16(len(nameBytes)))
	copy(sniEntry[3:], nameBytes)

	sniList := make([]byte, 2+len(sniEntry))
	binary.BigEndian.PutUint16(sniList[0:2], uint16(len(sniEntry)))
	copy(sniList[2:], sniEntry)

	ext := make([]byte, 4+len(sniList))
	binary.BigEndian.PutUint16(ext[0:2], 0x0000) // server_name
	binary.BigEndian.PutUint16(ext[2:4], uint16(len(sniList)))
	copy(ext[4:], sniList)

	body := make([]byte, 0, 128)
	body = append(body, 0x03, 0x03)              // legacy_version TLS 1.2
	body = append(body, make([]byte, 32)...)     // random
	body = append(body, 0x00)                    // session_id len
	body = append(body, 0x00, 0x02, 0x13, 0x01)  // cipher_suites
	body = append(body, 0x01, 0x00)              // compression_methods
	extLen := make([]byte, 2)
	binary.BigEndian.PutUint16(extLen, uint16(len(ext)))
	body = append(body, extLen...)
	body = append(body, ext...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x01 // ClientHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16 // Handshake
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func TestExtractTLSSNIAndHTTPHost(t *testing.T) {
	hello := buildTLSClientHello("api.claude.ai")
	if got := sniff.ExtractTLSSNI(hello); got != "api.claude.ai" {
		t.Fatalf("ExtractTLSSNI = %q, want api.claude.ai", got)
	}
	// Truncated prefixes must never panic.
	for i := 0; i < 20 && i < len(hello); i++ {
		_ = sniff.ExtractTLSSNI(hello[:i])
	}

	req := []byte("GET / HTTP/1.1\r\nHost: www.facebook.com:80\r\nUser-Agent: test\r\n\r\n")
	if got := sniff.ExtractHTTPHost(req); got != "www.facebook.com" {
		t.Fatalf("ExtractHTTPHost = %q, want www.facebook.com", got)
	}
	if got := sniff.ExtractHTTPHost([]byte("SSH-2.0-OpenSSH\r\nHost: evil.com\r\n\r\n")); got != "" {
		t.Fatalf("expected empty host for non-HTTP payload, got %q", got)
	}
}

func buildDNSQuery(id uint16, domain string, qtype uint16) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], id)
	msg[2] = 0x01 // RD=1
	binary.BigEndian.PutUint16(msg[4:6], 1)
	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0x00)
	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], dns.ClassIN)
	return append(msg, tail...)
}

func TestFakeIPPoolAndDNSResponse(t *testing.T) {
	pool, err := dns.NewFakeIPPool("198.18.0.0/15")
	if err != nil {
		t.Fatal(err)
	}
	ip1 := pool.GetIP("claude.ai")
	ip2 := pool.GetIP("CLAUDE.AI.")
	if !ip1.Equal(ip2) {
		t.Fatalf("expected stable Fake-IP, got %v vs %v", ip1, ip2)
	}
	if !pool.IsFakeIP(ip1) {
		t.Fatalf("expected %v to be in 198.18.0.0/15", ip1)
	}
	if dom := pool.GetDomain(ip1); dom != "claude.ai" {
		t.Fatalf("GetDomain(%v) = %q, want claude.ai", ip1, dom)
	}

	// A query returns Fake-IP answer.
	qA := buildDNSQuery(0x1234, "claude.ai", dns.TypeA)
	name, qtype, qclass, qend, err := dns.ParseQuestion(qA)
	if err != nil || name != "claude.ai" || qtype != dns.TypeA || qclass != dns.ClassIN {
		t.Fatalf("ParseQuestion A unexpected: %q %d %d %v", name, qtype, qclass, err)
	}
	respA := dns.BuildFakeIPResponse(qA, qend, qtype, ip1)
	if binary.BigEndian.Uint16(respA[6:8]) != 1 {
		t.Fatalf("expected ANCOUNT=1 for A response")
	}
	gotIP := net.IPv4(respA[len(respA)-4], respA[len(respA)-3], respA[len(respA)-2], respA[len(respA)-1])
	if !gotIP.Equal(ip1) {
		t.Fatalf("DNS A answer IP = %v, want %v", gotIP, ip1)
	}

	// AAAA query returns empty NOERROR (ANCOUNT=0).
	qAAAA := buildDNSQuery(0x5678, "claude.ai", dns.TypeAAAA)
	_, qtype, _, qend, err = dns.ParseQuestion(qAAAA)
	if err != nil {
		t.Fatal(err)
	}
	respAAAA := dns.BuildFakeIPResponse(qAAAA, qend, qtype, nil)
	if binary.BigEndian.Uint16(respAAAA[6:8]) != 0 || (respAAAA[3]&0x0F) != 0 {
		t.Fatalf("expected empty NOERROR for AAAA response, got ANCOUNT=%d rcode=%d",
			binary.BigEndian.Uint16(respAAAA[6:8]), respAAAA[3]&0x0F)
	}
}

func TestTCPRouter_SNIAllowlistUsesRecoveredDomain(t *testing.T) {
	// Mock SOCKS5 server capturing the requested target address and echoing peeked payload.
	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()

	gotTargetCh := make(chan string, 1)
	go func() {
		c, err := socksLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		addr, cmd, err := socks.Handshake(c)
		if err != nil || cmd != socks.CmdConnect {
			return
		}
		gotTargetCh <- addr.String()
		_ = socks.WriteReply(c, 0, nil)
		buf := make([]byte, 4096)
		n, _ := c.Read(buf)
		_, _ = c.Write(buf[:n])
	}()

	domains := sniff.NewDomainMatcher()
	domains.Add("claude.ai")
	router := &tcpRouter{
		upstream:   socks.NewSocks5Proxy(socksLn.Addr().String(), "", ""),
		ruleMode:   ebpf.RuleModeAllowlist,
		domains:    domains,
		listenPort: 12345,
		localIPs:   map[string]struct{}{"127.0.0.1": {}},
	}

	pairLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pairLn.Close()

	go func() {
		srv, err := pairLn.Accept()
		if err != nil {
			return
		}
		router.handle(context.Background(), srv)
	}()

	client, err := net.Dial("tcp4", pairLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	hello := buildTLSClientHello("api.claude.ai")
	go func() {
		_, _ = client.Write(hello)
	}()

	select {
	case target := <-gotTargetCh:
		if !strings.HasPrefix(target, "api.claude.ai:") {
			t.Fatalf("expected SOCKS5 CONNECT to recovered domain api.claude.ai, got %q", target)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SOCKS5 CONNECT")
	}

	echo := make([]byte, len(hello))
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatalf("read echoed ClientHello: %v", err)
	}
	if string(echo) != string(hello) {
		t.Fatalf("peeked ClientHello was not replayed intact")
	}
}
