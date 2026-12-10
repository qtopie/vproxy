package main

import (
	"bufio"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const defaultConnectHTTPAddr = "127.0.0.1:8118"
const connectHandshakeTimeout = 15 * time.Second

// parseConnectArgs parses flags and positional arguments for `vproxy connect`.
func parseConnectArgs(args []string, globalHTTP int) (host, port, proxyAddr string, err error) {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	httpFlag := fs.String("http", "", "local or upstream HTTP proxy port or address")
	if err := fs.Parse(args); err != nil {
		return "", "", "", err
	}

	rest := fs.Args()
	if len(rest) != 2 {
		return "", "", "", fmt.Errorf("usage: vproxy connect [--http <port|addr>] <host> <port>")
	}
	host = strings.TrimSpace(rest[0])
	port = strings.TrimSpace(rest[1])
	if host == "" || port == "" {
		return "", "", "", fmt.Errorf("host and port must not be empty")
	}

	proxyAddr = resolveConnectProxyAddr(*httpFlag, globalHTTP, os.Getenv("VPROXY_HTTP_ADDR"))
	return host, port, proxyAddr, nil
}

func resolveConnectProxyAddrFromFlag(flagVal string, changed bool, envAddr string) string {
	var raw string
	if changed {
		raw = strings.TrimSpace(flagVal)
	}
	if raw == "" {
		raw = strings.TrimSpace(envAddr)
	}
	if raw == "" {
		return defaultConnectHTTPAddr
	}
	if _, err := strconv.Atoi(raw); err == nil {
		return net.JoinHostPort("127.0.0.1", raw)
	}
	return raw
}

func resolveConnectProxyAddr(subFlag string, globalHTTP int, envAddr string) string {
	raw := strings.TrimSpace(subFlag)
	if raw == "" && globalHTTP > 0 && globalHTTP != 8118 {
		raw = strconv.Itoa(globalHTTP)
	}
	return resolveConnectProxyAddrFromFlag(raw, raw != "", envAddr)
}

func parseHTTPProxyTarget(proxyAddr string) (dialAddr string, authHeader string, err error) {
	if strings.Contains(proxyAddr, "://") {
		u, err := url.Parse(proxyAddr)
		if err != nil {
			return "", "", fmt.Errorf("invalid proxy URL %q: %w", proxyAddr, err)
		}
		if u.Host == "" {
			return "", "", fmt.Errorf("proxy URL %q missing host", proxyAddr)
		}
		if u.User != nil {
			userPass := u.User.String()
			authHeader = "Basic " + base64.StdEncoding.EncodeToString([]byte(userPass))
		}
		return u.Host, authHeader, nil
	}
	return proxyAddr, "", nil
}

// runConnect establishes an HTTP CONNECT tunnel to host:port via proxyAddr and
// bridges stdin/stdout with buffered pre-read forwarding and TCP half-close.
func runConnect(host, port, proxyAddr string, stdin io.Reader, stdout io.Writer) error {
	dialAddr, authHeader, err := parseHTTPProxyTarget(proxyAddr)
	if err != nil {
		return err
	}

	conn, err := net.DialTimeout("tcp", dialAddr, connectHandshakeTimeout)
	if err != nil {
		return fmt.Errorf("dial HTTP proxy %s: %w", dialAddr, err)
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(connectHandshakeTimeout)); err != nil {
		return fmt.Errorf("set handshake deadline: %w", err)
	}

	target := net.JoinHostPort(host, port)
	var reqBuilder strings.Builder
	fmt.Fprintf(&reqBuilder, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if authHeader != "" {
		fmt.Fprintf(&reqBuilder, "Proxy-Authorization: %s\r\n", authHeader)
	}
	if os.Getenv("VPROXY_WRAPPER") == "1" {
		reqBuilder.WriteString("X-Vproxy-Wrapper: 1\r\n")
	}
	reqBuilder.WriteString("\r\n")

	if _, err := io.WriteString(conn, reqBuilder.String()); err != nil {
		return fmt.Errorf("write CONNECT request: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fmt.Errorf("read CONNECT response: %w", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP CONNECT %s failed: %s", target, resp.Status)
	}

	if err := conn.SetDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear handshake deadline: %w", err)
	}

	// Flush any bytes already buffered by bufio.Reader (e.g., early SSH banner).
	if n := br.Buffered(); n > 0 {
		if _, err := io.CopyN(stdout, br, int64(n)); err != nil {
			return fmt.Errorf("flush buffered bytes: %w", err)
		}
	}

	upErrCh := make(chan error, 1)
	go func() {
		_, err := io.Copy(conn, stdin)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		upErrCh <- err
	}()

	downErrCh := make(chan error, 1)
	go func() {
		_, err := io.Copy(stdout, br)
		downErrCh <- err
	}()

	// Asymmetric shutdown:
	// 1. If server->stdout ends first, close conn and exit immediately so a blocked stdin.Read does not hang.
	// 2. If stdin->conn ends first (EOF), wait for server->stdout to drain trailing SSH exit packets.
	select {
	case downErr := <-downErrCh:
		_ = conn.Close()
		return downErr
	case upErr := <-upErrCh:
		if upErr != nil {
			_ = conn.Close()
			<-downErrCh
			return upErr
		}
		return <-downErrCh
	}
}
