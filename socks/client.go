// Package socks implements essential parts of SOCKS protocol.
package socks

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"syscall"
	"time"

	"github.com/qtopie/vproxy/proxy/ebpf"
	proxypkg "golang.org/x/net/proxy"
)

// DefaultDialerControl specifies the default dialer control function to use when bypassing transparent proxy redirection.
var DefaultDialerControl func(network, address string, c syscall.RawConn) error

// SOCKS request commands as defined in RFC 1928 section 4.
const (
	Version5        = 0x05 // SOCKS5 protocol version
	CmdConnect      = 1
	CmdBind         = 2
	CmdUDPAssociate = 3
)

// SOCKS address types as defined in RFC 1928 section 5.
const (
	AtypIPv4       = 1
	AtypDomainName = 3
	AtypIPv6       = 4
)

// Error represents a SOCKS error
type Error byte

func (err Error) Error() string {
	return "SOCKS error: " + strconv.Itoa(int(err))
}

// SOCKS errors as defined in RFC 1928 section 6.
const (
	ErrGeneralFailure       = Error(1)
	ErrConnectionNotAllowed = Error(2)
	ErrNetworkUnreachable   = Error(3)
	ErrHostUnreachable      = Error(4)
	ErrConnectionRefused    = Error(5)
	ErrTTLExpired           = Error(6)
	ErrCommandNotSupported  = Error(7)
	ErrAddressNotSupported  = Error(8)
	InfoUDPAssociate        = Error(9)
)

// MaxAddrLen is the maximum size of SOCKS address in bytes.
const MaxAddrLen = 1 + 1 + 255 + 2

// Addr represents a SOCKS address as defined in RFC 1928 section 5.
type Addr []byte

// String serializes SOCKS address a to string form.
func (a Addr) String() string {
	var host, port string

	switch a[0] { // address type
	case AtypDomainName:
		host = string(a[2 : 2+int(a[1])])
		port = strconv.Itoa((int(a[2+int(a[1])]) << 8) | int(a[2+int(a[1])+1]))
	case AtypIPv4:
		host = net.IP(a[1 : 1+net.IPv4len]).String()
		port = strconv.Itoa((int(a[1+net.IPv4len]) << 8) | int(a[1+net.IPv4len+1]))
	case AtypIPv6:
		host = net.IP(a[1 : 1+net.IPv6len]).String()
		port = strconv.Itoa((int(a[1+net.IPv6len]) << 8) | int(a[1+net.IPv6len+1]))
	}

	return net.JoinHostPort(host, port)
}

func readAddr(r io.Reader, b []byte) (Addr, error) {
	if len(b) < MaxAddrLen {
		return nil, io.ErrShortBuffer
	}
	_, err := io.ReadFull(r, b[:1]) // read 1st byte for address type
	if err != nil {
		return nil, err
	}

	switch b[0] {
	case AtypDomainName:
		_, err = io.ReadFull(r, b[1:2]) // read 2nd byte for domain length
		if err != nil {
			return nil, err
		}
		_, err = io.ReadFull(r, b[2:2+int(b[1])+2])
		return b[:1+1+int(b[1])+2], err
	case AtypIPv4:
		_, err = io.ReadFull(r, b[1:1+net.IPv4len+2])
		return b[:1+net.IPv4len+2], err
	case AtypIPv6:
		_, err = io.ReadFull(r, b[1:1+net.IPv6len+2])
		return b[:1+net.IPv6len+2], err
	}

	return nil, ErrAddressNotSupported
}

// ReadAddr reads just enough bytes from r to get a valid Addr.
func ReadAddr(r io.Reader) (Addr, error) {
	return readAddr(r, make([]byte, MaxAddrLen))
}

// DialSocks5 dials the given target through a SOCKS5 proxy at proxyAddr.
// It applies the same ebpf control (SO_MARK) used elsewhere to avoid redirect loops.
func DialSocks5(proxyAddr, target string) (net.Conn, error) {
	p := NewSocks5Proxy(proxyAddr, "", "")
	return p.DialTCP(context.Background(), target, 5*time.Second, DefaultDialerControl)
}

// SplitAddr slices a SOCKS address from beginning of b. Returns nil if failed.
func SplitAddr(b []byte) Addr {
	addrLen := 1
	if len(b) < addrLen {
		return nil
	}

	switch b[0] {
	case AtypDomainName:
		if len(b) < 2 {
			return nil
		}
		addrLen = 1 + 1 + int(b[1]) + 2
	case AtypIPv4:
		addrLen = 1 + net.IPv4len + 2
	case AtypIPv6:
		addrLen = 1 + net.IPv6len + 2
	default:
		return nil

	}

	if len(b) < addrLen {
		return nil
	}

	return b[:addrLen]
}

// ParseAddr parses the address in string s. Returns nil if failed.
func ParseAddr(s string) Addr {
	var addr Addr
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			addr = make([]byte, 1+net.IPv4len+2)
			addr[0] = AtypIPv4
			copy(addr[1:], ip4)
		} else {
			addr = make([]byte, 1+net.IPv6len+2)
			addr[0] = AtypIPv6
			copy(addr[1:], ip)
		}
	} else {
		if len(host) > 255 {
			return nil
		}
		addr = make([]byte, 1+1+len(host)+2)
		addr[0] = AtypDomainName
		addr[1] = byte(len(host))
		copy(addr[2:], host)
	}

	portnum, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil
	}

	addr[len(addr)-2], addr[len(addr)-1] = byte(portnum>>8), byte(portnum)

	return addr
}

// Handshake fast-tracks SOCKS initialization to get target address and command.
func Handshake(rw io.ReadWriter) (Addr, byte, error) {
	// Read RFC 1928 for request and reply structure and sizes.
	buf := make([]byte, MaxAddrLen)
	// read VER, NMETHODS, METHODS
	if _, err := io.ReadFull(rw, buf[:2]); err != nil {
		return nil, 0, fmt.Errorf("failed to read VER and NMETHODS: %w", err)
	}
	nmethods := buf[1]
	if _, err := io.ReadFull(rw, buf[:nmethods]); err != nil {
		return nil, 0, fmt.Errorf("failed to read METHODS: %w", err)
	}
	// write VER METHOD
	if _, err := rw.Write([]byte{Version5, 0}); err != nil {
		return nil, 0, fmt.Errorf("failed to write greeting response: %w", err)
	}
	// read VER CMD RSV ATYP DST.ADDR DST.PORT
	if _, err := io.ReadFull(rw, buf[:3]); err != nil {
		return nil, 0, fmt.Errorf("failed to read request header: %w", err)
	}
	cmd := buf[1]
	addr, err := readAddr(rw, buf)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to read target address: %w", err)
	}

	return addr, cmd, nil
}

// WriteReply writes a SOCKS5 reply to w.
func WriteReply(w io.Writer, rep Error, addr Addr) error {
	if addr == nil {
		addr = []byte{AtypIPv4, 0, 0, 0, 0, 0, 0}
	}
	_, err := w.Write(append([]byte{Version5, byte(rep), 0}, addr...))
	return err
}

// ControlDialer wraps a control function to implement proxy.Dialer
type ControlDialer struct {
	Context context.Context
	Timeout time.Duration
	Control func(network, address string, c syscall.RawConn) error
}

func (d *ControlDialer) Dial(network, address string) (net.Conn, error) {
	control := d.Control
	if control == nil {
		control = DefaultDialerControl
	}
	if control == nil {
		control = ebpf.GetDialerControl()
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	nd := &net.Dialer{
		Timeout: timeout,
		Control: control,
	}
	if host, _, err := net.SplitHostPort(address); err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			nd.Control = nil
		}
	}
	ctx := d.Context
	if ctx == nil {
		ctx = context.Background()
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := nd.DialContext(dialCtx, network, address)
	if err != nil {
		return nil, err
	}

	// Set an initial deadline for SOCKS5 handshake/negotiation.
	// This will be cleared by the caller (DialTCP or DialUDP) once the handshake finishes.
	conn.SetDeadline(time.Now().Add(timeout))
	return conn, nil
}

// Socks5Proxy implements an upstream SOCKS5 proxy with both TCP dialer and a
// simple UDP ASSOC handler.
type Socks5Proxy struct {
	Addr string
	User string
	Pass string
}

func NewSocks5Proxy(addr, user, pass string) *Socks5Proxy {
	return &Socks5Proxy{Addr: addr, User: user, Pass: pass}
}

// DialTCP dials a TCP connection to targetAddr via upstream SOCKS5.
// control is an optional function to apply to the underlying TCP connection to the SOCKS server.
func (s *Socks5Proxy) DialTCP(ctx context.Context, targetAddr string, timeout time.Duration, control func(network, address string, c syscall.RawConn) error) (net.Conn, error) {
	var auth *proxypkg.Auth
	if s.User != "" {
		auth = &proxypkg.Auth{User: s.User, Password: s.Pass}
	}

	d := &ControlDialer{
		Context: ctx,
		Timeout: timeout,
		Control: control,
	}
	dialer, err := proxypkg.SOCKS5("tcp", s.Addr, auth, d)
	if err != nil {
		return nil, err
	}
	conn, err := dialer.Dial("tcp", targetAddr)
	if err != nil {
		return nil, err
	}
	// Handshake successful, reset connection deadline so normal data transmission isn't cut off!
	conn.SetDeadline(time.Time{})
	return conn, nil
}

// UDPAssociate represents an active SOCKS5 UDP ASSOCIATE session capable of
// multiplexing datagrams to/from arbitrary targets over a single control + relay channel.
type UDPAssociate struct {
	ctrlConn net.Conn
	udpConn  *net.UDPConn
}

// SendTo encapsulates payload with a SOCKS5 UDP header for dst and writes it to the relay.
func (u *UDPAssociate) SendTo(dst Addr, payload []byte) error {
	if len(dst) == 0 {
		return ErrAddressNotSupported
	}
	pkt := make([]byte, 3+len(dst)+len(payload))
	copy(pkt[3:], dst)
	copy(pkt[3+len(dst):], payload)
	_, err := u.udpConn.Write(pkt)
	return err
}

// RecvFrom reads a SOCKS5 UDP datagram from the relay and returns the payload
// copied into b along with the source SOCKS address.
func (u *UDPAssociate) RecvFrom(b []byte) (int, Addr, error) {
	buf := make([]byte, 65535)
	n, err := u.udpConn.Read(buf)
	if err != nil {
		return 0, nil, err
	}
	if n < 4 {
		return 0, nil, io.ErrUnexpectedEOF
	}
	// RFC 1928: drop fragmented UDP datagrams if FRAG != 0.
	if buf[2] != 0 {
		return 0, nil, fmt.Errorf("fragmented socks5 udp packet not supported (frag=%d)", buf[2])
	}
	addr := SplitAddr(buf[3:n])
	if addr == nil {
		return 0, nil, fmt.Errorf("invalid socks udp header")
	}
	src := make(Addr, len(addr))
	copy(src, addr)
	dataOffset := 3 + len(addr)
	copied := copy(b, buf[dataOffset:n])
	return copied, src, nil
}

// SetReadDeadline sets the read deadline on the underlying UDP relay socket.
func (u *UDPAssociate) SetReadDeadline(t time.Time) error {
	return u.udpConn.SetReadDeadline(t)
}

// SetDeadline sets both read and write deadlines on the underlying UDP relay socket.
func (u *UDPAssociate) SetDeadline(t time.Time) error {
	return u.udpConn.SetDeadline(t)
}

// Close closes both the TCP control connection and the UDP relay socket.
func (u *UDPAssociate) Close() error {
	_ = u.ctrlConn.Close()
	return u.udpConn.Close()
}

// DialUDPAssociate establishes a SOCKS5 UDP ASSOCIATE session without binding to a single target.
func (s *Socks5Proxy) DialUDPAssociate(ctx context.Context, timeout time.Duration, control func(network, address string, c syscall.RawConn) error) (*UDPAssociate, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	// 1. 建立 TCP 控制连接（ControlDialer 会为握手设置初始 deadline）
	d := &ControlDialer{
		Context: ctx,
		Timeout: timeout,
		Control: control,
	}
	ctrlConn, err := d.Dial("tcp", s.Addr)
	if err != nil {
		return nil, fmt.Errorf("udp associate: failed to connect to socks server: %w", err)
	}

	// 2. SOCKS5 认证与 UDP ASSOCIATE 请求（无认证握手）
	if _, err := ctrlConn.Write([]byte{Version5, 1, 0}); err != nil {
		_ = ctrlConn.Close()
		return nil, err
	}
	buf := make([]byte, MaxAddrLen)
	if _, err := io.ReadFull(ctrlConn, buf[:2]); err != nil {
		_ = ctrlConn.Close()
		return nil, err
	}
	if buf[0] != Version5 || buf[1] != 0x00 {
		_ = ctrlConn.Close()
		return nil, ErrConnectionNotAllowed
	}

	// 发送 UDP ASSOCIATE 请求 (地址设为 0.0.0.0:0)
	req := []byte{Version5, CmdUDPAssociate, 0, AtypIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := ctrlConn.Write(req); err != nil {
		_ = ctrlConn.Close()
		return nil, err
	}

	// 读取服务器返回的 VER, REP, RSV
	if _, err := io.ReadFull(ctrlConn, buf[:3]); err != nil {
		_ = ctrlConn.Close()
		return nil, err
	}
	if buf[0] != Version5 {
		_ = ctrlConn.Close()
		return nil, ErrGeneralFailure
	}
	if buf[1] != 0x00 {
		_ = ctrlConn.Close()
		return nil, Error(buf[1])
	}
	relayAddr, err := readAddr(ctrlConn, buf)
	if err != nil {
		_ = ctrlConn.Close()
		return nil, err
	}

	// 若服务端返回 0.0.0.0 / :: 作为 BND.ADDR，则回退到 TCP 控制连接的对端 IP
	relayTarget := relayAddr.String()
	if rHost, rPort, splitErr := net.SplitHostPort(relayTarget); splitErr == nil {
		if rIP := net.ParseIP(rHost); rIP != nil && rIP.IsUnspecified() {
			if tcpRemote, ok := ctrlConn.RemoteAddr().(*net.TCPAddr); ok && tcpRemote.IP != nil {
				relayTarget = net.JoinHostPort(tcpRemote.IP.String(), rPort)
			}
		}
	}

	// 3. 创建本地 UDP Socket 准备与服务器的转发地址通信
	if control == nil {
		control = DefaultDialerControl
	}
	if control == nil {
		control = ebpf.GetDialerControl()
	}
	nd := &net.Dialer{
		Timeout: timeout,
		Control: control,
	}
	if rHost, _, splitErr := net.SplitHostPort(relayTarget); splitErr == nil {
		if rIP := net.ParseIP(rHost); rIP != nil && rIP.IsLoopback() {
			nd.Control = nil
		}
	}
	udpConn, err := nd.DialContext(ctx, "udp", relayTarget)
	if err != nil {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("udp associate: failed to dial relay %s: %w", relayTarget, err)
	}

	// Handshake successful, reset ctrlConn deadline so the associate TCP control connection doesn't timeout!
	_ = ctrlConn.SetDeadline(time.Time{})

	return &UDPAssociate{
		ctrlConn: ctrlConn,
		udpConn:  udpConn.(*net.UDPConn),
	}, nil
}

// DialUDP implements SOCKS5 UDP ASSOCIATE bound to a single targetAddr.
func (s *Socks5Proxy) DialUDP(ctx context.Context, targetAddr string, timeout time.Duration, control func(network, address string, c syscall.RawConn) error) (net.Conn, error) {
	target := ParseAddr(targetAddr)
	if target == nil {
		return nil, fmt.Errorf("invalid target address: %s", targetAddr)
	}
	assoc, err := s.DialUDPAssociate(ctx, timeout, control)
	if err != nil {
		return nil, err
	}
	return &socksUDPConn{
		UDPConn: assoc.udpConn,
		assoc:   assoc,
		target:  target,
	}, nil
}

// socksUDPConn wraps a UDP connection with SOCKS5 encapsulation.
type socksUDPConn struct {
	*net.UDPConn
	assoc  *UDPAssociate
	target Addr
}

func (c *socksUDPConn) Write(b []byte) (int, error) {
	if err := c.assoc.SendTo(c.target, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *socksUDPConn) Read(b []byte) (int, error) {
	n, _, err := c.assoc.RecvFrom(b)
	return n, err
}

func (c *socksUDPConn) Close() error {
	return c.assoc.Close()
}

// ClientConnect performs a SOCKS5 client CONNECT handshake over an existing
// TCP connection to a SOCKS5 server. On success the provided conn is now a
// proxied connection to target and may be used to send/receive application
// data. This is intended to be used with a pre-established TCP connection to
// the SOCKS server (e.g. from a warm connection pool).
func ClientConnect(conn net.Conn, target string) error {
	// greeting: VER, NMETHODS, METHODS
	if _, err := conn.Write([]byte{Version5, 1, 0}); err != nil {
		return err
	}
	buf := make([]byte, MaxAddrLen)
	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return err
	}
	if buf[0] != Version5 || buf[1] != 0x00 {
		return ErrConnectionNotAllowed
	}

	addr := ParseAddr(target)
	if addr == nil {
		return ErrAddressNotSupported
	}

	req := append([]byte{Version5, CmdConnect, 0}, addr...)
	if _, err := conn.Write(req); err != nil {
		return err
	}

	// read reply header: VER, REP, RSV (ATYP is read by readAddr below)
	if _, err := io.ReadFull(conn, buf[:3]); err != nil {
		return err
	}
	if buf[0] != Version5 {
		return ErrGeneralFailure
	}
	if buf[1] != 0x00 {
		return Error(buf[1])
	}
	// consume bind addr (ATYP + BND.ADDR + BND.PORT)
	if _, err := readAddr(conn, buf); err != nil {
		return err
	}

	return nil
}
