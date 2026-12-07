package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRunConnect_SuccessAndBufferedBanner(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	reqCh := make(chan string, 1)
	eofSeen := make(chan bool, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		reqCh <- fmt.Sprintf("%s %s", req.Method, req.Host)

		// Send 200 OK followed immediately by SSH banner in the same write
		// to verify bufio.Reader pre-read bytes are flushed to stdout.
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\nSSH-2.0-OpenSSH_9.0\r\n")

		// Read client payload until client calls CloseWrite() (EOF)
		clientData, err := io.ReadAll(br)
		eofSeen <- (err == nil && string(clientData) == "SSH-2.0-Client\r\n")

		// Send trailing server bytes AFTER client CloseWrite to verify half-close drain
		_, _ = io.WriteString(conn, "EXIT-OK\n")
	}()

	stdin := strings.NewReader("SSH-2.0-Client\r\n")
	var stdout bytes.Buffer

	done := make(chan error, 1)
	go func() {
		done <- runConnect("github.com", "22", ln.Addr().String(), stdin, &stdout)
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runConnect failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("runConnect timed out")
	}

	if gotReq := <-reqCh; gotReq != "CONNECT github.com:22" {
		t.Fatalf("unexpected CONNECT request: %q", gotReq)
	}
	if !<-eofSeen {
		t.Fatal("server did not observe clean client payload + CloseWrite EOF")
	}

	wantOut := "SSH-2.0-OpenSSH_9.0\r\nEXIT-OK\n"
	if stdout.String() != wantOut {
		t.Fatalf("stdout mismatch: got %q, want %q", stdout.String(), wantOut)
	}
}

func TestRunConnect_Non200Status(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		_, _ = http.ReadRequest(br)
		_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nforbidden")
	}()

	var stdout bytes.Buffer
	err = runConnect("github.com", "22", ln.Addr().String(), strings.NewReader(""), &stdout)
	if err == nil {
		t.Fatal("expected error for 403 Forbidden, got nil")
	}
	if !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 in error, got: %v", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected empty stdout on error, got %q", stdout.String())
	}
}

func TestRunConnect_IPv6Target(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	reqCh := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		reqCh <- req.Host
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	}()

	var stdout bytes.Buffer
	err = runConnect("::1", "22", "http://"+ln.Addr().String(), strings.NewReader(""), &stdout)
	if err != nil {
		t.Fatalf("runConnect IPv6 failed: %v", err)
	}
	if got := <-reqCh; got != "[::1]:22" {
		t.Fatalf("expected [::1]:22, got %q", got)
	}
}

func TestRunConnect_WrapperHeader(t *testing.T) {
	t.Setenv("VPROXY_WRAPPER", "1")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	hdrCh := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		hdrCh <- req.Header.Get("X-Vproxy-Wrapper")
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	}()

	var stdout bytes.Buffer
	if err := runConnect("github.com", "22", ln.Addr().String(), strings.NewReader(""), &stdout); err != nil {
		t.Fatalf("runConnect failed: %v", err)
	}
	if got := <-hdrCh; got != "1" {
		t.Fatalf("expected X-Vproxy-Wrapper: 1, got %q", got)
	}
}

func TestParseConnectArgs(t *testing.T) {
	t.Setenv("VPROXY_HTTP_ADDR", "127.0.0.1:9118")

	host, port, proxyAddr, err := parseConnectArgs([]string{"github.com", "22"}, 8118)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if host != "github.com" || port != "22" || proxyAddr != "127.0.0.1:9118" {
		t.Fatalf("unexpected result: %s %s %s", host, port, proxyAddr)
	}

	// Subcommand --http flag overrides VPROXY_HTTP_ADDR
	host, port, proxyAddr, err = parseConnectArgs([]string{"--http", "8888", "gitlab.com", "2222"}, 8118)
	if err != nil {
		t.Fatalf("unexpected error with --http: %v", err)
	}
	if host != "gitlab.com" || port != "2222" || proxyAddr != "127.0.0.1:8888" {
		t.Fatalf("unexpected result with --http: %s %s %s", host, port, proxyAddr)
	}
}
