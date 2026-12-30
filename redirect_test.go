package main

import (
	"net/http"
	"net/url"
	"testing"
)

func TestGetRedirectGet(t *testing.T) {
	// Constructed URL to match a nginx redirect:
	// `return 302 https://login.luzifer.io/login?go=$scheme://$http_host$request_uri;`
	testURL := "https://example.com/login?go=https://example.com/inner?foo=bar&bar=foo"
	expectURL := "https://example.com/inner?bar=foo&foo=bar"

	req, _ := http.NewRequest(http.MethodGet, testURL, nil)

	rURL, err := getRedirectURL(req, "")
	if err != nil {
		t.Errorf("getRedirectURL caused an error in GET: %s", err)
	}

	if expectURL != rURL {
		t.Errorf("Result did not match expected URL: %q != %q", rURL, expectURL)
	}
}

func TestGetRedirectFallback(t *testing.T) {
	testURL := "https://example.com/login"
	expectURL := "https://example.com/default"

	req, _ := http.NewRequest(http.MethodGet, testURL, nil)

	rURL, err := getRedirectURL(req, expectURL)
	if err != nil {
		t.Errorf("getRedirectURL caused an error in GET: %s", err)
	}

	if expectURL != rURL {
		t.Errorf("Result did not match expected URL: %q != %q", rURL, expectURL)
	}
}

func TestGetRedirectPost(t *testing.T) {
	testURL := "https://example.com/login"
	expectURL := "https://example.com/inner?foo=bar"

	body := url.Values{
		"go":    []string{expectURL},
		"other": []string{"param"},
	}
	req, _ := http.NewRequest(http.MethodPost, testURL, nil)
	req.Form = body // Force-set the form values to emulate parsed form

	rURL, err := getRedirectURL(req, "")
	if err != nil {
		t.Errorf("getRedirectURL caused an error in POST: %s", err)
	}

	if expectURL != rURL {
		t.Errorf("Result did not match expected URL: %q != %q", rURL, expectURL)
	}
}

func TestValidateRedirectURL(t *testing.T) {
	tests := []struct {
		name          string
		rawURL        string
		allowedDomain string
		requireHTTPS  bool
		wantErr       bool
	}{
		{name: "exact domain https", rawURL: "https://example.com/path", allowedDomain: ".example.com", requireHTTPS: true},
		{name: "subdomain https", rawURL: "https://app.example.com/d/abc?orgId=1", allowedDomain: ".example.com", requireHTTPS: true},
		{name: "relative path", rawURL: "debug", allowedDomain: ".example.com", requireHTTPS: true},
		{name: "rooted relative path", rawURL: "/app?x=1", allowedDomain: ".example.com", requireHTTPS: true},
		{name: "external host rejected", rawURL: "https://evil.com/", allowedDomain: ".example.com", requireHTTPS: true, wantErr: true},
		{name: "suffix spoof prefix", rawURL: "https://evilexample.com/", allowedDomain: ".example.com", requireHTTPS: true, wantErr: true},
		{name: "suffix spoof suffix", rawURL: "https://example.com.evil.com/", allowedDomain: ".example.com", requireHTTPS: true, wantErr: true},
		{name: "userinfo trick", rawURL: "https://example.com@evil.com/", allowedDomain: ".example.com", requireHTTPS: true, wantErr: true},
		{name: "protocol relative", rawURL: "//evil.com/path", allowedDomain: ".example.com", requireHTTPS: true, wantErr: true},
		{name: "backslash relative", rawURL: `/\evil.com`, allowedDomain: ".example.com", requireHTTPS: true, wantErr: true},
		{name: "javascript scheme", rawURL: "javascript:alert(1)", allowedDomain: ".example.com", requireHTTPS: false, wantErr: true},
		{name: "data scheme", rawURL: "data:text/html,<script>alert(1)</script>", allowedDomain: ".example.com", requireHTTPS: false, wantErr: true},
		{name: "http rejected when secure", rawURL: "http://app.example.com/", allowedDomain: ".example.com", requireHTTPS: true, wantErr: true},
		{name: "http allowed when insecure", rawURL: "http://app.example.com/", allowedDomain: ".example.com", requireHTTPS: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u, err := url.Parse(tc.rawURL)
			if err != nil {
				t.Fatalf("unexpected url.Parse error for %q: %v", tc.rawURL, err)
			}
			err = validateRedirectURL(u, tc.allowedDomain, tc.requireHTTPS)
			if tc.wantErr && err == nil {
				t.Errorf("expected error for %q, got nil", tc.rawURL)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("unexpected error for %q: %v", tc.rawURL, err)
			}
		})
	}
}
