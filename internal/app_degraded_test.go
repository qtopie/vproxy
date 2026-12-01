package internal

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestDegradedStartup_NoHealthyUpstreamSkipsTransparent(t *testing.T) {
	app := &App{
		Config: &Config{
			Upstreams: []string{"socks5://127.0.0.1:59999"},
		},
	}
	sm := NewServerManager(app.Config.Upstreams, 1*time.Minute, 100*time.Millisecond)
	ph := NewProxyHandler(sm, NewRuleManager(nil), 0, 0, 0, 0)
	app.ph = ph

	var transparentCalled atomic.Int32
	var selfHealCalled atomic.Int32

	app.initTransparentOrDegrade(
		sm,
		ph,
		func() error {
			transparentCalled.Add(1)
			return nil
		},
		func() error {
			selfHealCalled.Add(1)
			return nil
		},
	)

	if transparentCalled.Load() != 0 || selfHealCalled.Load() != 0 {
		t.Fatalf("expected transparent and selfHeal not to be called, got transparent=%d selfHeal=%d",
			transparentCalled.Load(), selfHealCalled.Load())
	}
	if !app.IsDegraded() {
		t.Fatal("expected app to be in degraded mode")
	}
	if app.IsTransparentActive() {
		t.Fatal("expected transparentActive to be false in degraded mode")
	}
}

func TestDegradedStartup_EmptyUpstreamsStartsNormally(t *testing.T) {
	app := &App{
		Config: &Config{
			Upstreams: []string{},
		},
	}
	sm := NewServerManager(app.Config.Upstreams, 1*time.Minute, 100*time.Millisecond)
	ph := NewProxyHandler(sm, NewRuleManager(nil), 0, 0, 0, 0)
	app.ph = ph

	var transparentCalled atomic.Int32
	var selfHealCalled atomic.Int32

	app.initTransparentOrDegrade(
		sm,
		ph,
		func() error {
			transparentCalled.Add(1)
			return nil
		},
		func() error {
			selfHealCalled.Add(1)
			return nil
		},
	)

	if transparentCalled.Load() != 1 || selfHealCalled.Load() != 1 {
		t.Fatalf("expected transparent=1 selfHeal=1, got transparent=%d selfHeal=%d",
			transparentCalled.Load(), selfHealCalled.Load())
	}
	if app.IsDegraded() {
		t.Fatal("expected empty upstreams not to trigger degraded mode")
	}
	if !app.IsTransparentActive() {
		t.Fatal("expected transparentActive to be true for empty upstreams")
	}
}

func TestDegradedStartup_AutoRecoversWhenUpstreamHealthy(t *testing.T) {
	app := &App{
		Config: &Config{
			Upstreams: []string{"socks5://127.0.0.1:59998"},
		},
	}
	sm := NewServerManager(app.Config.Upstreams, 1*time.Minute, 100*time.Millisecond)
	ph := NewProxyHandler(sm, NewRuleManager(nil), 0, 0, 0, 0)
	app.ph = ph

	var transparentCalled atomic.Int32
	var selfHealCalled atomic.Int32
	startFn := func() error {
		transparentCalled.Add(1)
		return nil
	}
	healFn := func() error {
		selfHealCalled.Add(1)
		return nil
	}

	app.initTransparentOrDegrade(sm, ph, startFn, healFn)
	if !app.IsDegraded() {
		t.Fatal("expected degraded mode initially")
	}

	// Simulate upstream becoming healthy
	sm.mu.Lock()
	sm.activeServer = "socks5://127.0.0.1:59998"
	sm.mu.Unlock()

	app.recoverTransparent(sm, ph, startFn, healFn)

	if app.IsDegraded() {
		t.Fatal("expected degraded mode to clear after recovery")
	}
	if !app.IsTransparentActive() {
		t.Fatal("expected transparentActive to become true after recovery")
	}
	if transparentCalled.Load() != 1 || selfHealCalled.Load() != 1 {
		t.Fatalf("expected recovery to invoke transparent=1 selfHeal=1, got transparent=%d selfHeal=%d",
			transparentCalled.Load(), selfHealCalled.Load())
	}

	// Idempotent second call must not re-run StartTransparent
	app.recoverTransparent(sm, ph, startFn, healFn)
	if transparentCalled.Load() != 1 {
		t.Fatalf("expected idempotent recovery, got transparent=%d", transparentCalled.Load())
	}
}
