package simple

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/sessions"
	"golang.org/x/crypto/bcrypt"

	"github.com/Luzifer/nginx-sso/plugins"
)

func newTestSimpleAuth(t *testing.T, expire, maxLifetime int, basicAuth bool) (*AuthSimple, *sessions.CookieStore, time.Time) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("s3cr3t"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("generating test bcrypt hash: %v", err)
	}

	store := sessions.NewCookieStore([]byte("0123456789abcdef0123456789abcdef"))
	maxAge := expire
	if maxLifetime > maxAge {
		maxAge = maxLifetime
	}
	store.MaxAge(maxAge)

	now := time.Now().Truncate(time.Second)
	auth := New(store)
	auth.now = func() time.Time { return now }

	cfgYAML := fmt.Sprintf(`
cookie:
  prefix: nginx-sso
  expire: %d
  max_lifetime: %d
  secure: true
  same_site: lax
providers:
  simple:
    enable_basic_auth: %t
    users:
      alice: %q
    groups:
      root: ["alice"]
`, expire, maxLifetime, basicAuth, string(hash))

	if err := auth.Configure([]byte(cfgYAML)); err != nil {
		t.Fatalf("Configure failed: %v", err)
	}

	return auth, store, now
}

func TestLoginPostOnlyAndRejectsQueryParams(t *testing.T) {
	auth, _, _ := newTestSimpleAuth(t, 3600, 0, false)

	getReq := httptest.NewRequest(http.MethodGet, "/login?code=1&simple-username=alice&simple-password=s3cr3t", nil)
	getRec := httptest.NewRecorder()
	if _, _, err := auth.Login(getRec, getReq); err != plugins.ErrNoValidUserFound {
		t.Fatalf("expected ErrNoValidUserFound for GET login, got %v", err)
	}

	queryPostReq := httptest.NewRequest(http.MethodPost, "/login?simple-username=alice&simple-password=s3cr3t", nil)
	queryPostRec := httptest.NewRecorder()
	if _, _, err := auth.Login(queryPostRec, queryPostReq); err != plugins.ErrNoValidUserFound {
		t.Fatalf("expected ErrNoValidUserFound for POST with query-string creds, got %v", err)
	}

	form := url.Values{
		"simple-username": []string{"alice"},
		"simple-password": []string{"s3cr3t"},
	}
	postReq := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRec := httptest.NewRecorder()
	user, _, err := auth.Login(postRec, postReq)
	if err != nil || user != "alice" {
		t.Fatalf("expected valid POST login for alice, got user=%q err=%v", user, err)
	}

	cookies := postRec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 cookie, got %d", len(cookies))
	}
	if cookies[0].SameSite != http.SameSiteLaxMode {
		t.Errorf("expected SameSite=Lax, got %v", cookies[0].SameSite)
	}
	if !cookies[0].HttpOnly || !cookies[0].Secure {
		t.Errorf("expected HttpOnly and Secure cookie flags")
	}
}

func TestBasicAuth(t *testing.T) {
	auth, _, _ := newTestSimpleAuth(t, 3600, 0, true)

	okReq := httptest.NewRequest(http.MethodGet, "/auth", nil)
	okReq.SetBasicAuth("alice", "s3cr3t")
	user, groups, err := auth.DetectUser(httptest.NewRecorder(), okReq)
	if err != nil || user != "alice" || len(groups) != 1 || groups[0] != "root" {
		t.Fatalf("expected basic auth success for alice/root, got user=%q groups=%v err=%v", user, groups, err)
	}

	unknownReq := httptest.NewRequest(http.MethodGet, "/auth", nil)
	unknownReq.SetBasicAuth("nobody", "s3cr3t")
	if _, _, err := auth.DetectUser(httptest.NewRecorder(), unknownReq); err != plugins.ErrNoValidUserFound {
		t.Fatalf("expected ErrNoValidUserFound for unknown user, got %v", err)
	}
}

func TestLongExpirationAndHardMaxLifetime(t *testing.T) {
	sixtyDays := 60 * 24 * 3600
	auth, _, now := newTestSimpleAuth(t, sixtyDays, sixtyDays, false)

	form := url.Values{
		"simple-username": []string{"alice"},
		"simple-password": []string{"s3cr3t"},
	}
	postReq := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRec := httptest.NewRecorder()
	if _, _, err := auth.Login(postRec, postReq); err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	cookie := postRec.Result().Cookies()[0]
	if cookie.MaxAge != sixtyDays {
		t.Fatalf("expected cookie MaxAge=%d (60d), got %d", sixtyDays, cookie.MaxAge)
	}

	// Simulate 59 days elapsed: cookie should still be valid and capped to 1 remaining day.
	auth.now = func() time.Time { return now.Add(59 * 24 * time.Hour) }
	req59 := httptest.NewRequest(http.MethodGet, "/auth", nil)
	req59.AddCookie(cookie)
	rec59 := httptest.NewRecorder()
	user, _, err := auth.DetectUser(rec59, req59)
	if err != nil || user != "alice" {
		t.Fatalf("expected valid session at 59d, got user=%q err=%v", user, err)
	}
	renewed := rec59.Result().Cookies()[0]
	if renewed.MaxAge != 24*3600 {
		t.Fatalf("expected renewed MaxAge capped to %d (1d remaining), got %d", 24*3600, renewed.MaxAge)
	}

	// Simulate 61 days elapsed from issued_at: hard cap rejects even renewed cookie.
	auth.now = func() time.Time { return now.Add(61 * 24 * time.Hour) }
	req61 := httptest.NewRequest(http.MethodGet, "/auth", nil)
	req61.AddCookie(renewed)
	if _, _, err := auth.DetectUser(httptest.NewRecorder(), req61); err != plugins.ErrNoValidUserFound {
		t.Fatalf("expected hard expiration after 60d max_lifetime, got %v", err)
	}
}
