//go:build linux && !android

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/qtopie/vproxy/proxy/ebpf"
	"github.com/qtopie/vproxy/socks"
	"golang.org/x/sys/unix"
)

func TestParseRuleMode(t *testing.T) {
	cases := []struct {
		in      string
		want    uint8
		wantErr bool
	}{
		{"", ebpf.RuleModeAll, false},
		{"all", ebpf.RuleModeAll, false},
		{"  BYPASS ", ebpf.RuleModeBypass, false},
		{"allowlist", ebpf.RuleModeAllowlist, false},
		{"unknown", 0, true},
	}
	for _, tc := range cases {
		got, err := parseRuleMode(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("parseRuleMode(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && got != tc.want {
			t.Errorf("parseRuleMode(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestLoadConfig_Validation(t *testing.T) {
	dir := t.TempDir()

	validPath := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(validPath, []byte(`{"upstream_socks":"127.0.0.1:1080","rule_mode":"bypass"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(validPath)
	if err != nil {
		t.Fatalf("loadConfig valid failed: %v", err)
	}
	if cfg.Dev != "br-lan" || cfg.ListenAddr != ":12345" || cfg.ProxyMark != 0x1 || cfg.BypassMark != 0xff {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	invalidCases := []struct {
		name string
		body string
	}{
		{"missing_upstream", `{"dev":"br-lan"}`},
		{"bad_upstream", `{"upstream_socks":"not-host-port"}`},
		{"bad_rule_mode", `{"upstream_socks":"127.0.0.1:1080","rule_mode":"bogus"}`},
		{"empty_dev", `{"dev":"","upstream_socks":"127.0.0.1:1080"}`},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".json")
			if err := os.WriteFile(p, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadConfig(p); err == nil {
				t.Errorf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestValidateConfigDeep(t *testing.T) {
	dir := t.TempDir()
	goodCIDR := filepath.Join(dir, "match.cidr")
	if err := os.WriteFile(goodCIDR, []byte("# comment\n142.250.0.0/15\n2001:4860::/32 # ipv6\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badCIDR := filepath.Join(dir, "bad.cidr")
	if err := os.WriteFile(badCIDR, []byte("# comment\n8.8.8.8/32\nnot-a-cidr\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	okCfg := &Config{
		Dev:           "br-lan",
		ListenAddr:    ":12345",
		UpstreamSOCKS: "127.0.0.1:1080",
		RuleMode:      "allowlist",
		AllSources:    true,
		MacWhitelist:  []string{"aa:bb:cc:dd:ee:ff"},
		IPWhitelist:   []string{"192.168.1.10", "fd00::1"},
		MatchCIDRFile: goodCIDR,
	}
	bypassN, matchN, err := validateConfigDeep(okCfg)
	if err != nil {
		t.Fatalf("expected valid config, got error: %v", err)
	}
	if bypassN != 0 || matchN != 2 {
		t.Fatalf("unexpected counts: bypass=%d match=%d", bypassN, matchN)
	}

	badCases := []struct {
		name string
		cfg  Config
	}{
		{"bad_mac", Config{Dev: "br-lan", ListenAddr: ":12345", UpstreamSOCKS: "127.0.0.1:1080", MacWhitelist: []string{"bad-mac"}}},
		{"bad_ip", Config{Dev: "br-lan", ListenAddr: ":12345", UpstreamSOCKS: "127.0.0.1:1080", IPWhitelist: []string{"999.1.1.1"}}},
		{"bad_cidr_line", Config{Dev: "br-lan", ListenAddr: ":12345", UpstreamSOCKS: "127.0.0.1:1080", MatchCIDRFile: badCIDR}},
		{"missing_cidr_file", Config{Dev: "br-lan", ListenAddr: ":12345", UpstreamSOCKS: "127.0.0.1:1080", BypassCIDRFile: filepath.Join(dir, "missing.cidr")}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := validateConfigDeep(&tc.cfg); err == nil {
				t.Errorf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestLoadCIDRFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cidrs.txt")
	content := `
# full line comment
10.0.0.0/8
192.168.0.0/16 # inline comment
invalid-cidr
172.16.0.0/12
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	var added []string
	n, err := loadCIDRFile(path, func(cidr string) error {
		if cidr == "invalid-cidr" {
			return errors.New("bad cidr")
		}
		added = append(added, cidr)
		return nil
	})
	if err != nil {
		t.Fatalf("loadCIDRFile failed: %v", err)
	}
	if n != 3 || len(added) != 3 {
		t.Fatalf("got %d entries (%v), want 3", n, added)
	}
	if added[1] != "192.168.0.0/16" {
		t.Fatalf("inline comment not stripped: %q", added[1])
	}

	// Verify E2BIG (map full) fails fast instead of silently skipping.
	_, err = loadCIDRFile(path, func(cidr string) error {
		return unix.E2BIG
	})
	if !errors.Is(err, unix.E2BIG) {
		t.Fatalf("expected E2BIG error on map full, got: %v", err)
	}
}

func buildOrigDstCmsgLevel(level, typ int32, data []byte) []byte {
	hdrLen := syscall.CmsgLen(len(data))
	buf := make([]byte, syscall.CmsgSpace(len(data)))
	hdr := (*syscall.Cmsghdr)(unsafe.Pointer(&buf[0]))
	hdr.Level = level
	hdr.Type = typ
	hdr.SetLen(hdrLen)
	copy(buf[syscall.CmsgLen(0):], data)
	return buf
}

func TestParseOrigDst(t *testing.T) {
	// Valid sockaddr_in for 8.8.4.4:53
	var raw [16]byte
	binary.LittleEndian.PutUint16(raw[0:2], syscall.AF_INET)
	binary.BigEndian.PutUint16(raw[2:4], 53)
	copy(raw[4:8], []byte{8, 8, 4, 4})

	addr, err := parseOrigDst(buildOrigDstCmsgLevel(syscall.SOL_IP, unix.IP_RECVORIGDSTADDR, raw[:]))
	if err != nil {
		t.Fatalf("parseOrigDst valid ipv4 failed: %v", err)
	}
	if !addr.IP.Equal(net.IPv4(8, 8, 4, 4)) || addr.Port != 53 {
		t.Fatalf("got %v, want 8.8.4.4:53", addr)
	}

	// Valid sockaddr_in6 for [2001:4860:4860::8888]:53
	var raw6 [28]byte
	binary.LittleEndian.PutUint16(raw6[0:2], syscall.AF_INET6)
	binary.BigEndian.PutUint16(raw6[2:4], 53)
	copy(raw6[8:24], net.ParseIP("2001:4860:4860::8888").To16())

	addr6, err := parseOrigDst(buildOrigDstCmsgLevel(syscall.SOL_IPV6, unix.IPV6_RECVORIGDSTADDR, raw6[:]))
	if err != nil {
		t.Fatalf("parseOrigDst valid ipv6 failed: %v", err)
	}
	if !addr6.IP.Equal(net.ParseIP("2001:4860:4860::8888")) || addr6.Port != 53 {
		t.Fatalf("got %v, want [2001:4860:4860::8888]:53", addr6)
	}

	// IPv4-mapped IPv6 [::ffff:1.1.1.1]:443 must normalize to pure IPv4.
	var mapped [28]byte
	binary.LittleEndian.PutUint16(mapped[0:2], syscall.AF_INET6)
	binary.BigEndian.PutUint16(mapped[2:4], 443)
	copy(mapped[8:24], net.ParseIP("::ffff:1.1.1.1").To16())

	addrMapped, err := parseOrigDst(buildOrigDstCmsgLevel(syscall.SOL_IPV6, unix.IPV6_RECVORIGDSTADDR, mapped[:]))
	if err != nil {
		t.Fatalf("parseOrigDst ipv4-mapped failed: %v", err)
	}
	if addrMapped.IP.To4() == nil || addrMapped.String() != "1.1.1.1:443" {
		t.Fatalf("got %v, want 1.1.1.1:443", addrMapped)
	}

	// Truncated IPv4/IPv6 cmsgs must return error, NOT panic.
	if _, err := parseOrigDst(buildOrigDstCmsgLevel(syscall.SOL_IP, unix.IP_RECVORIGDSTADDR, []byte{1, 2, 3})); err == nil {
		t.Fatalf("expected error for truncated ipv4 cmsg, got nil")
	}
	if _, err := parseOrigDst(buildOrigDstCmsgLevel(syscall.SOL_IPV6, unix.IPV6_RECVORIGDSTADDR, make([]byte, 12))); err == nil {
		t.Fatalf("expected error for truncated ipv6 cmsg, got nil")
	}

	// Empty OOB must return error.
	if _, err := parseOrigDst(nil); err == nil {
		t.Fatalf("expected error for empty oob, got nil")
	}
}

func TestIsSelfProxyTarget(t *testing.T) {
	localIPs := map[string]struct{}{
		"127.0.0.1":   {},
		"::1":         {},
		"192.168.1.1": {},
		"fd00::1":     {},
	}
	cases := []struct {
		target string
		port   int
		want   bool
	}{
		{"127.0.0.1:12345", 12345, true},
		{"[::1]:12345", 12345, true},
		{"[::]:12345", 12345, true},
		{"[fd00::1]:12345", 12345, true},
		{"[2001:db8::1]:12345", 12345, false},
		{"192.168.1.1:12345", 12345, true},
		{"0.0.0.0:12345", 12345, true},
		{"192.168.1.1:443", 12345, false},
		{"8.8.8.8:12345", 12345, false},
		{"127.0.0.1:12345", 0, false},
	}
	for _, tc := range cases {
		if got := isSelfProxyTarget(tc.target, tc.port, localIPs); got != tc.want {
			t.Errorf("isSelfProxyTarget(%q, %d) = %v, want %v", tc.target, tc.port, got, tc.want)
		}
	}
}

func TestRelayBiDir_HalfClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Backend waits until it sees EOF from client, then sends a full response.
	backendReady := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, err := io.ReadAll(conn)
		if err != nil {
			return
		}
		_, _ = conn.Write(append([]byte("RESP:"), req...))
		close(backendReady)
	}()

	// Create a client TCP pair via loopback so both sides support CloseWrite().
	pairLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pairLn.Close()

	clientConnCh := make(chan net.Conn, 1)
	go func() {
		c, err := pairLn.Accept()
		if err == nil {
			clientConnCh <- c
		}
	}()

	clientSide, err := net.Dial("tcp", pairLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer clientSide.Close()

	proxyLeft := <-clientConnCh
	defer proxyLeft.Close()

	proxyRight, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer proxyRight.Close()

	done := make(chan struct{})
	go func() {
		relayBiDir(proxyLeft, proxyRight)
		close(done)
	}()

	// Client sends data and half-closes its write side.
	if _, err := clientSide.Write([]byte("hello-half-close")); err != nil {
		t.Fatal(err)
	}
	if err := clientSide.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}

	resp, err := io.ReadAll(clientSide)
	if err != nil {
		t.Fatalf("read response after half-close: %v", err)
	}
	if string(resp) != "RESP:hello-half-close" {
		t.Fatalf("got %q, want %q", string(resp), "RESP:hello-half-close")
	}
	<-backendReady
	<-done
}

func TestHandleTCP_SelfLoopGuard(t *testing.T) {
	var dialed atomic.Int32
	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamLn.Close()
	go func() {
		for {
			c, err := upstreamLn.Accept()
			if err != nil {
				return
			}
			dialed.Add(1)
			_ = c.Close()
		}
	}()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	listenPort := proxyLn.Addr().(*net.TCPAddr).Port

	router := &tcpRouter{
		upstream:   socks.NewSocks5Proxy(upstreamLn.Addr().String(), "", ""),
		ruleMode:   ebpf.RuleModeAll,
		listenPort: listenPort,
		localIPs:   map[string]struct{}{"127.0.0.1": {}},
	}
	go func() {
		c, err := proxyLn.Accept()
		if err != nil {
			return
		}
		router.handle(context.Background(), c)
	}()

	c, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.ReadAll(c)
	if dialed.Load() != 0 {
		t.Fatalf("expected self-loop connection to be dropped before dialing upstream, got %d dials", dialed.Load())
	}
}

func TestUDPNAT_MultiPacketSessionAndCap(t *testing.T) {
	// Mock SOCKS5 UDP relay that echoes payload back with "ECHO:" prefix and original dst as source.
	relayConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer relayConn.Close()
	relayPort := relayConn.LocalAddr().(*net.UDPAddr).Port

	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, peer, err := relayConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 10 {
				continue
			}
			addr := socks.SplitAddr(buf[3:n])
			if addr == nil {
				continue
			}
			payload := buf[3+len(addr) : n]
			reply := make([]byte, 0, 3+len(addr)+5+len(payload))
			reply = append(reply, 0, 0, 0)
			reply = append(reply, addr...)
			reply = append(reply, []byte("ECHO:")...)
			reply = append(reply, payload...)
			_, _ = relayConn.WriteToUDP(reply, peer)
		}
	}()

	// Mock SOCKS5 TCP control server returning 0.0.0.0:<relayPort> to exercise unspecified-IP fallback.
	ctrlLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ctrlLn.Close()

	var assocCount atomic.Int32
	go func() {
		for {
			c, err := ctrlLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				assocCount.Add(1)
				buf := make([]byte, 64)
				if _, err := io.ReadFull(conn, buf[:3]); err != nil {
					return
				}
				_, _ = conn.Write([]byte{socks.Version5, 0x00})
				if _, err := io.ReadFull(conn, buf[:10]); err != nil {
					return
				}
				rep := []byte{
					socks.Version5, 0x00, 0x00, socks.AtypIPv4,
					0, 0, 0, 0, // 0.0.0.0 forces fallback to ctrl peer IP
					byte(relayPort >> 8), byte(relayPort),
				}
				_, _ = conn.Write(rep)
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	type gotReply struct {
		src     string
		client  string
		payload string
	}
	replyCh := make(chan gotReply, 8)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	nat := newUDPNAT(socks.NewSocks5Proxy(ctrlLn.Addr().String(), "", ""), nil, 0, 12345, map[string]struct{}{"127.0.0.1": {}}, false)
	nat.idleTTL = 2 * time.Second
	nat.maxSessions = 1
	nat.replyFn = func(src, clientAddr *net.UDPAddr, payload []byte) error {
		replyCh <- gotReply{
			src:     src.String(),
			client:  clientAddr.String(),
			payload: string(payload),
		}
		return nil
	}
	defer nat.closeAll()

	client1 := &net.UDPAddr{IP: net.IPv4(192, 168, 1, 10), Port: 50001}
	dst1 := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}
	dst2 := &net.UDPAddr{IP: net.ParseIP("2606:4700:4700::1111"), Port: 443}

	// Send 2 packets (IPv4 + IPv6 targets) from client1 -> should reuse 1 UDP ASSOCIATE session.
	nat.handlePacket(ctx, client1, dst1, []byte("pkt1"))
	nat.handlePacket(ctx, client1, dst2, []byte("pkt2"))

	// Send a packet from client2 while maxSessions=1 -> should be rejected cleanly.
	client2 := &net.UDPAddr{IP: net.ParseIP("2001:db8::11"), Port: 50002}
	nat.handlePacket(ctx, client2, dst1, []byte("blocked"))

	received := make(map[string]string)
	for i := 0; i < 2; i++ {
		select {
		case r := <-replyCh:
			if r.client != client1.String() {
				t.Fatalf("unexpected client %q, want %q", r.client, client1.String())
			}
			received[r.src] = r.payload
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for UDP reply %d", i+1)
		}
	}

	if received["8.8.8.8:53"] != "ECHO:pkt1" || received["[2606:4700:4700::1111]:443"] != "ECHO:pkt2" {
		t.Fatalf("unexpected replies: %+v", received)
	}
	if got := assocCount.Load(); got != 1 {
		t.Fatalf("expected exactly 1 UDP ASSOCIATE session (reused + capped), got %d", got)
	}
	if !bytes.Equal([]byte(received["8.8.8.8:53"]), []byte("ECHO:pkt1")) {
		t.Fatal("payload mismatch")
	}
}
