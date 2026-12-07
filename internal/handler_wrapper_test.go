package internal

import (
	"net/http"
	"testing"
)

func TestResolveForwardAction_WrapperOverridesFinalDirect(t *testing.T) {
	rm := NewRuleManager([]string{
		"DOMAIN,internal.local,DIRECT",
		"DOMAIN,blocked.local,BLOCK",
		"FINAL,DIRECT",
	})

	// 1. Wrapper overrides FINAL,DIRECT -> ActionProxy
	act, ruleType := resolveForwardAction(rm, "github.com", 22, "", 0, true)
	if act != ActionProxy || ruleType != "FINAL" {
		t.Fatalf("expected ActionProxy on FINAL with wrapper, got %v (%s)", act, ruleType)
	}

	// 2. Without wrapper, FINAL,DIRECT remains ActionDirect
	act, _ = resolveForwardAction(rm, "github.com", 22, "", 0, false)
	if act != ActionDirect {
		t.Fatalf("expected ActionDirect without wrapper, got %v", act)
	}

	// 3. Explicit DIRECT rule is preserved even with wrapper
	act, _ = resolveForwardAction(rm, "internal.local", 80, "", 0, true)
	if act != ActionDirect {
		t.Fatalf("expected explicit DIRECT preserved, got %v", act)
	}

	// 4. Explicit BLOCK rule is preserved even with wrapper
	act, _ = resolveForwardAction(rm, "blocked.local", 443, "", 0, true)
	if act != ActionBlock {
		t.Fatalf("expected explicit BLOCK preserved, got %v", act)
	}
}

func TestIsWrapperProxyRequest(t *testing.T) {
	req1, _ := http.NewRequest(http.MethodConnect, "https://github.com:22", nil)
	req1.Header.Set("X-Vproxy-Wrapper", "1")
	if !isWrapperProxyRequest(req1) {
		t.Fatal("expected X-Vproxy-Wrapper: 1 to be detected")
	}
	if req1.Header.Get("X-Vproxy-Wrapper") != "" {
		t.Fatal("expected X-Vproxy-Wrapper header to be stripped")
	}

	req2, _ := http.NewRequest(http.MethodGet, "http://github.com/", nil)
	req2.Header.Set("Proxy-Authorization", wrapperProxyAuthHeader)
	if !isWrapperProxyRequest(req2) {
		t.Fatal("expected wrapper Proxy-Authorization to be detected")
	}
	if req2.Header.Get("Proxy-Authorization") != "" {
		t.Fatal("expected wrapper Proxy-Authorization header to be stripped")
	}

	req3, _ := http.NewRequest(http.MethodGet, "http://github.com/", nil)
	if isWrapperProxyRequest(req3) {
		t.Fatal("expected normal request not to be detected as wrapper")
	}
}
