package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"sort"
	"strings"
	"syscall"
	"text/template"
	"time"

	"github.com/Masterminds/sprig/v3"
	"github.com/flosch/pongo2"
	"github.com/gorilla/context"
	"github.com/gorilla/sessions"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	yaml "gopkg.in/yaml.v3"

	"github.com/Luzifer/nginx-sso/plugins"
	"github.com/Luzifer/rconfig/v2"
)

type mainConfig struct {
	ACL      acl                  `yaml:"acl"`
	AuditLog auditLogger          `yaml:"audit_log"`
	Cookie   plugins.CookieConfig `yaml:"cookie"`
	Listen   struct {
		Addr string `yaml:"addr"`
		Port int    `yaml:"port"`
	} `yaml:"listen"`
	Login struct {
		Title           string            `yaml:"title" json:"title"`
		DefaultMethod   string            `yaml:"default_method" json:"default_method"`
		DefaultRedirect string            `yaml:"default_redirect" json:"default_redirect"`
		HideMFAField    bool              `yaml:"hide_mfa_field" json:"hide_mfa_field"`
		Names           map[string]string `yaml:"names" json:"names"`
	} `yaml:"login"`
	Plugins struct {
		Directory string `yaml:"directory"`
	} `yaml:"plugins"`
	RateLimit rateLimitConfig `yaml:"rate_limit"`
}

type loginMethodView struct {
	ID               string
	Label            string
	Fields           []plugins.LoginField
	Active           bool
	NeedsLoginButton bool
}

var (
	cfg = struct {
		ConfigFile     string `flag:"config,c" default:"config.yaml" env:"CONFIG" description:"Location of the configuration file"`
		AuthKey        string `flag:"authkey" env:"COOKIE_AUTHENTICATION_KEY" description:"Cookie authentication key"`
		LogLevel       string `flag:"log-level" default:"info" description:"Level of logs to display (debug, info, warn, error)"`
		TemplateDir    string `flag:"frontend-dir" default:"./frontend/" env:"FRONTEND_DIR" description:"Location of the directory containing the web assets"`
		VersionAndExit bool   `flag:"version" default:"false" description:"Prints current version and exits"`
	}{}

	mainCfg     = defaultMainConfig()
	cookieStore *sessions.CookieStore
	rateLimiter = newAuthRateLimiter(rateLimitConfig{})

	version = "dev"
)

func defaultMainConfig() *mainConfig {
	c := &mainConfig{}
	c.Cookie = plugins.DefaultCookieConfig()
	c.Listen.Addr = "127.0.0.1"
	c.Listen.Port = 8082
	c.Login.DefaultRedirect = ""
	c.AuditLog.TrustedIPHeaders = []string{"X-Forwarded-For", "RemoteAddr", "X-Real-IP"}
	c.AuditLog.Headers = []string{"x-origin-uri"}
	return c
}

func newCookieStore(c plugins.CookieConfig) *sessions.CookieStore {
	store := sessions.NewCookieStore([]byte(c.AuthKey))
	maxAge := c.Expire
	if c.MaxLifetime > maxAge {
		maxAge = c.MaxLifetime
	}
	if maxAge > 0 {
		store.MaxAge(maxAge)
	}
	return store
}

func init() {
	rconfig.AutoEnv(true)
	if err := rconfig.Parse(&cfg); err != nil {
		log.WithError(err).Fatal("Unable to parse commandline options")
	}

	if l, err := log.ParseLevel(cfg.LogLevel); err != nil {
		log.WithError(err).Fatal("Unable to parse log level")
	} else {
		log.SetLevel(l)
	}

	if cfg.VersionAndExit {
		fmt.Printf("nginx-sso %s\n", version)
		os.Exit(0)
	}
}

func loadConfiguration() ([]byte, error) {
	yamlSource, err := os.ReadFile(cfg.ConfigFile)
	if err != nil {
		return nil, errors.Wrap(err, "reading configuration file")
	}

	tpl, err := template.New("config").Funcs(sprig.FuncMap()).Parse(string(yamlSource))
	if err != nil {
		return nil, errors.Wrap(err, "parsing config as template")
	}

	buf := new(bytes.Buffer)
	if err = tpl.Execute(buf, nil); err != nil {
		return nil, errors.Wrap(err, "executing config as template")
	}

	nextCfg := defaultMainConfig()
	if err = yaml.Unmarshal(buf.Bytes(), nextCfg); err != nil {
		return nil, errors.Wrap(err, "loading configuration file")
	}

	if cfg.AuthKey != "" {
		nextCfg.Cookie.AuthKey = cfg.AuthKey
	}

	if err = nextCfg.ACL.Validate(); err != nil {
		return nil, errors.Wrap(err, "validating ACL configuration")
	}

	mainCfg = nextCfg
	return buf.Bytes(), nil
}

func initializeModules(yamlSource []byte) error {
	if mainCfg.Plugins.Directory != "" {
		if err := loadPlugins(mainCfg.Plugins.Directory); err != nil {
			return errors.Wrap(err, "Unable to load plugins")
		}
	}

	if err := initializeAuthenticators(yamlSource); err != nil {
		return fmt.Errorf("Unable to configure authentication: %s", err)
	}

	if err := initializeMFAProviders(yamlSource); err != nil {
		return fmt.Errorf("Unable to configure MFA providers: %s", err)
	}

	return nil
}

func buildLoginMethods(active map[string][]plugins.LoginField) []loginMethodView {
	ids := make([]string, 0, len(active))
	for id := range active {
		if len(mainCfg.Login.Names) > 0 && mainCfg.Login.Names[id] == "" {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)

	methods := make([]loginMethodView, 0, len(ids))
	hasActive := false
	for _, id := range ids {
		fields := active[id]
		needsBtn := true
		for _, f := range fields {
			if f.Type == "button" {
				needsBtn = false
				break
			}
		}
		label := mainCfg.Login.Names[id]
		if label == "" {
			label = id
		}
		isActive := id == mainCfg.Login.DefaultMethod
		if isActive {
			hasActive = true
		}
		methods = append(methods, loginMethodView{
			ID:               id,
			Label:            label,
			Fields:           fields,
			Active:           isActive,
			NeedsLoginButton: needsBtn,
		})
	}
	if !hasActive && len(methods) > 0 {
		methods[0].Active = true
	}
	return methods
}

func main() {
	yamlSource, err := loadConfiguration()
	if err != nil {
		log.WithError(err).Fatal("Unable to load configuration")
	}

	rateLimiter.configure(mainCfg.RateLimit)
	cookieStore = newCookieStore(mainCfg.Cookie)
	registerModules()

	if err = initializeModules(yamlSource); err != nil {
		log.WithError(err).Fatal("Unable to initialize modules")
	}

	http.HandleFunc("/", handleRootRequest)
	http.HandleFunc("/auth", handleAuthRequest)
	http.HandleFunc("/debug", handleLoginDebug)
	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("OK")) })
	http.HandleFunc("/login", handleLoginRequest)
	http.HandleFunc("/logout", handleLogoutRequest)

	srv := &http.Server{
		Addr:              fmt.Sprintf("%s:%d", mainCfg.Listen.Addr, mainCfg.Listen.Port),
		Handler:           context.ClearHandler(http.DefaultServeMux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.WithError(err).Fatal("HTTP server failed")
		}
	}()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGHUP)

	for sig := range sigChan {
		switch sig {
		case syscall.SIGHUP:
			if yamlSource, err = loadConfiguration(); err != nil {
				log.WithError(err).Error("Unable to reload configuration")
				continue
			}

			rateLimiter.configure(mainCfg.RateLimit)
			cookieStore = newCookieStore(mainCfg.Cookie)
			resetAuthenticators()
			resetMFAProviders()
			registerModules()

			if err = initializeModules(yamlSource); err != nil {
				log.WithError(err).Error("Unable to initialize modules")
			}

		default:
			log.Fatalf("Received unexpected signal: %v", sig)
		}
	}
}

func handleRootRequest(res http.ResponseWriter, r *http.Request) {
	// In case of a request to `/` redirect to login utilizing the default redirect
	http.Redirect(res, r, "login", http.StatusFound)
}

func handleAuthRequest(res http.ResponseWriter, r *http.Request) {
	ip := mainCfg.AuditLog.findIP(r)
	_, _, hasBasic := r.BasicAuth()
	if hasBasic && !rateLimiter.Allow(ip) {
		mainCfg.AuditLog.Log(auditEventLoginFailure, r, map[string]string{"reason": "rate limited"}) // #nosec G104 - This is only logging
		http.Error(res, "Too many failed authentication attempts", http.StatusTooManyRequests)
		return
	}

	user, groups, err := detectUser(res, r)

	switch err {
	case plugins.ErrNoValidUserFound:
		if hasBasic {
			rateLimiter.RecordFailure(ip)
		}
		// No valid user found, check whether special anonymous "user" has access
		// Username is set to 0x0 character to prevent accidental whitelist-match
		if mainCfg.ACL.HasAccess(string(byte(0x0)), nil, r) {
			mainCfg.AuditLog.Log(auditEventValidate, r, map[string]string{"result": "anonymous access granted"}) // #nosec G104 - This is only logging
			res.WriteHeader(http.StatusOK)
			return
		}

		mainCfg.AuditLog.Log(auditEventValidate, r, map[string]string{"result": "no valid user found"}) // #nosec G104 - This is only logging
		http.Error(res, "No valid user found", http.StatusUnauthorized)

	case nil:
		if hasBasic {
			rateLimiter.Reset(ip)
		}
		if !mainCfg.ACL.HasAccess(user, groups, r) {
			mainCfg.AuditLog.Log(auditEventAccessDenied, r, map[string]string{"username": user}) // #nosec G104 - This is only logging
			http.Error(res, "Access denied for this resource", http.StatusForbidden)
			return
		}

		mainCfg.AuditLog.Log(auditEventValidate, r, map[string]string{"result": "valid user found", "username": user}) // #nosec G104 - This is only logging

		res.Header().Set("X-Username", user)
		res.WriteHeader(http.StatusOK)

	default:
		log.WithError(err).Error("Error while handling auth request")
		http.Error(res, "Something went wrong", http.StatusInternalServerError)
	}
}

func handleLoginRequest(res http.ResponseWriter, r *http.Request) {
	redirURL, err := getRedirectURL(r, mainCfg.Login.DefaultRedirect)
	if err != nil {
		http.Error(res, "Invalid redirect URL specified", http.StatusBadRequest)
		return
	}

	if user, groups, err := detectUser(res, r); err == nil {
		// There is already a valid user
		if redirURL != "" {
			http.Redirect(res, r, redirURL, http.StatusFound)
			return
		}
		sortedGroups := append([]string(nil), groups...)
		sort.Strings(sortedGroups)
		tpl := pongo2.Must(pongo2.FromFile(path.Join(cfg.TemplateDir, "index.html")))
		if err := tpl.ExecuteWriter(pongo2.Context{
			"logged_in_user":   user,
			"logged_in_groups": strings.Join(sortedGroups, ", "),
			"login":            mainCfg.Login,
		}, res); err != nil {
			log.WithError(err).Error("Unable to render template")
			http.Error(res, "Something went wrong", http.StatusInternalServerError)
		}
		return
	}

	loginRedirect := "/login"
	if redirURL != "" {
		loginRedirect = "/login?go=" + url.QueryEscape(redirURL)
	}

	auditFields := map[string]string{
		"go": redirURL,
	}

	if r.Method == http.MethodPost || r.URL.Query().Get("code") != "" {
		ip := mainCfg.AuditLog.findIP(r)
		if !rateLimiter.Allow(ip) {
			auditFields["reason"] = "rate limited"
			mainCfg.AuditLog.Log(auditEventLoginFailure, r, auditFields) // #nosec G104 - This is only logging
			http.Error(res, "Too many failed login attempts", http.StatusTooManyRequests)
			return
		}

		// Simple authentication
		user, mfaCfgs, err := loginUser(res, r)
		switch err {
		case plugins.ErrNoValidUserFound:
			rateLimiter.RecordFailure(ip)
			auditFields["reason"] = "invalid credentials"
			mainCfg.AuditLog.Log(auditEventLoginFailure, r, auditFields) // #nosec G104 - This is only logging
			http.Redirect(res, r, loginRedirect, http.StatusFound)
			return
		case nil:
			// Don't handle for now, MFA validation comes first
		default:
			auditFields["reason"] = "error"
			auditFields["error"] = err.Error()
			mainCfg.AuditLog.Log(auditEventLoginFailure, r, auditFields) // #nosec G104 - This is only logging
			log.WithError(err).Error("Login failed with unexpected error")
			http.Redirect(res, r, loginRedirect, http.StatusFound)
			return
		}

		// MFA validation against configs from login
		err = validateMFA(res, r, user, mfaCfgs)
		switch err {
		case plugins.ErrNoValidUserFound:
			rateLimiter.RecordFailure(ip)
			auditFields["reason"] = "invalid credentials"
			mainCfg.AuditLog.Log(auditEventLoginFailure, r, auditFields) // #nosec G104 - This is only logging
			res.Header().Del("Set-Cookie")                               // Remove login cookie
			http.Redirect(res, r, loginRedirect, http.StatusFound)
			return

		case nil:
			rateLimiter.Reset(ip)
			mainCfg.AuditLog.Log(auditEventLoginSuccess, r, auditFields) // #nosec G104 - This is only logging
			target := redirURL
			if target == "" {
				target = "/login"
			}
			http.Redirect(res, r, target, http.StatusFound)
			return

		default:
			auditFields["reason"] = "error"
			auditFields["error"] = err.Error()
			mainCfg.AuditLog.Log(auditEventLoginFailure, r, auditFields) // #nosec G104 - This is only logging
			log.WithError(err).Error("Login failed with unexpected error")
			res.Header().Del("Set-Cookie") // Remove login cookie
			http.Redirect(res, r, loginRedirect, http.StatusFound)
			return
		}
	}

	// Store redirect URL in session (required for oAuth2 flows)
	sess, _ := cookieStore.Get(r, strings.Join([]string{mainCfg.Cookie.Prefix, "main"}, "-")) // #nosec G104 - On error empty session is returned
	sess.Options = mainCfg.Cookie.GetSessionOpts()
	sess.Values["go"] = redirURL

	if err := sess.Save(r, res); err != nil {
		log.WithError(err).Error("Unable to save session")
		http.Error(res, "Something went wrong", http.StatusInternalServerError)
		return
	}

	activeMethods := getFrontendAuthenticators()
	// Render login page
	tpl := pongo2.Must(pongo2.FromFile(path.Join(cfg.TemplateDir, "index.html")))
	if err := tpl.ExecuteWriter(pongo2.Context{
		"active_methods": activeMethods,
		"methods":        buildLoginMethods(activeMethods),
		"go":             redirURL,
		"login":          mainCfg.Login,
	}, res); err != nil {
		log.WithError(err).Error("Unable to render template")
		http.Error(res, "Something went wrong", http.StatusInternalServerError)
	}
}

func handleLogoutRequest(res http.ResponseWriter, r *http.Request) {
	redirURL, err := getRedirectURL(r, mainCfg.Login.DefaultRedirect)
	if err != nil {
		http.Error(res, "Invalid redirect URL specified", http.StatusBadRequest)
		return
	}

	mainCfg.AuditLog.Log(auditEventLogout, r, nil) // #nosec G104 - This is only logging
	if err := logoutUser(res, r); err != nil {
		log.WithError(err).Error("Failed to logout user")
		http.Error(res, "Something went wrong", http.StatusInternalServerError)
		return
	}

	if redirURL == "" {
		redirURL = "/login"
	}
	http.Redirect(res, r, redirURL, http.StatusFound)
}

func handleLoginDebug(w http.ResponseWriter, r *http.Request) {
	user, groups, err := detectUser(w, r)
	switch err {
	case nil:
		// All fine

	case plugins.ErrNoValidUserFound:
		http.Redirect(w, r, "login", http.StatusFound)
		return

	default:
		log.WithError(err).Error("Failed to get user for login debug")
		http.Error(w, "Something went wrong", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
	fmt.Fprintln(w, "Successfully logged in:")
	fmt.Fprintf(w, "- Username: %s\n", user)
	fmt.Fprintf(w, "- Groups: %s\n", strings.Join(groups, ","))
}
