package main

import (
	"sync"
	"time"
)

const (
	defaultRateLimitMaxFailures   = 10
	defaultRateLimitWindowSeconds = 300
	rateLimitCleanupInterval      = 60 * time.Second
)

type rateLimitConfig struct {
	MaxFailures   int  `yaml:"max_failures"`
	WindowSeconds int  `yaml:"window_seconds"`
	Disabled      bool `yaml:"disabled"`
}

func (c rateLimitConfig) effectiveMaxFailures() int {
	if c.MaxFailures > 0 {
		return c.MaxFailures
	}
	return defaultRateLimitMaxFailures
}

func (c rateLimitConfig) effectiveWindow() time.Duration {
	if c.WindowSeconds > 0 {
		return time.Duration(c.WindowSeconds) * time.Second
	}
	return defaultRateLimitWindowSeconds * time.Second
}

type authRateLimiter struct {
	mu          sync.Mutex
	failures    map[string][]time.Time
	maxFailures int
	window      time.Duration
	disabled    bool
	now         func() time.Time
	lastCleanup time.Time
}

func newAuthRateLimiter(cfg rateLimitConfig) *authRateLimiter {
	now := time.Now
	return &authRateLimiter{
		failures:    make(map[string][]time.Time),
		maxFailures: cfg.effectiveMaxFailures(),
		window:      cfg.effectiveWindow(),
		disabled:    cfg.Disabled,
		now:         now,
		lastCleanup: now(),
	}
}

func (rl *authRateLimiter) configure(cfg rateLimitConfig) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.maxFailures = cfg.effectiveMaxFailures()
	rl.window = cfg.effectiveWindow()
	rl.disabled = cfg.Disabled
}

func (rl *authRateLimiter) pruneLocked(ip string, cutoff time.Time) []time.Time {
	ts := rl.failures[ip]
	if len(ts) == 0 {
		return nil
	}
	keep := 0
	for _, t := range ts {
		if t.After(cutoff) {
			ts[keep] = t
			keep++
		}
	}
	if keep == 0 {
		delete(rl.failures, ip)
		return nil
	}
	ts = ts[:keep]
	rl.failures[ip] = ts
	return ts
}

func (rl *authRateLimiter) cleanupLocked(now time.Time, cutoff time.Time) {
	if now.Sub(rl.lastCleanup) < rateLimitCleanupInterval && len(rl.failures) < 1024 {
		return
	}
	rl.lastCleanup = now
	for ip := range rl.failures {
		rl.pruneLocked(ip, cutoff)
	}
}

func (rl *authRateLimiter) Allow(ip string) bool {
	if rl == nil {
		return true
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.disabled {
		return true
	}
	now := rl.now()
	cutoff := now.Add(-rl.window)
	rl.cleanupLocked(now, cutoff)
	return len(rl.pruneLocked(ip, cutoff)) < rl.maxFailures
}

func (rl *authRateLimiter) RecordFailure(ip string) {
	if rl == nil {
		return
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.disabled {
		return
	}
	now := rl.now()
	cutoff := now.Add(-rl.window)
	rl.cleanupLocked(now, cutoff)
	ts := rl.pruneLocked(ip, cutoff)
	rl.failures[ip] = append(ts, now)
}

func (rl *authRateLimiter) Reset(ip string) {
	if rl == nil {
		return
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.failures, ip)
}
