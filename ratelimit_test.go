package main

import (
	"testing"
	"time"
)

func TestAuthRateLimiter(t *testing.T) {
	now := time.Date(2026, 12, 30, 20, 0, 0, 0, time.UTC)
	rl := newAuthRateLimiter(rateLimitConfig{MaxFailures: 3, WindowSeconds: 60})
	rl.now = func() time.Time { return now }

	ip := "192.0.2.1"
	if !rl.Allow(ip) {
		t.Fatal("expected initial request to be allowed")
	}

	rl.RecordFailure(ip)
	rl.RecordFailure(ip)
	if !rl.Allow(ip) {
		t.Fatal("expected request below threshold to be allowed")
	}

	rl.RecordFailure(ip)
	if rl.Allow(ip) {
		t.Fatal("expected request at threshold to be blocked")
	}

	if !rl.Allow("192.0.2.2") {
		t.Fatal("expected different IP to remain allowed")
	}

	now = now.Add(61 * time.Second)
	if !rl.Allow(ip) {
		t.Fatal("expected request to be allowed after window expires")
	}

	rl.RecordFailure(ip)
	rl.RecordFailure(ip)
	rl.RecordFailure(ip)
	if rl.Allow(ip) {
		t.Fatal("expected request to be blocked again")
	}

	rl.Reset(ip)
	if !rl.Allow(ip) {
		t.Fatal("expected Reset to clear failures")
	}
}
