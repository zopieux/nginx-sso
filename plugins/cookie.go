package plugins

import (
	"net/http"
	"strings"

	"github.com/gorilla/sessions"
)

type CookieConfig struct {
	Domain      string `yaml:"domain"`
	AuthKey     string `yaml:"authentication_key"`
	Expire      int    `yaml:"expire"`
	MaxLifetime int    `yaml:"max_lifetime"`
	Prefix      string `yaml:"prefix"`
	Secure      bool   `yaml:"secure"`
	SameSite    string `yaml:"same_site"`
}

func (c CookieConfig) ParseSameSite() http.SameSite {
	switch strings.ToLower(strings.TrimSpace(c.SameSite)) {
	case "strict":
		return http.SameSiteStrictMode
	case "none":
		return http.SameSiteNoneMode
	default:
		return http.SameSiteLaxMode
	}
}

func (c CookieConfig) GetSessionOpts() *sessions.Options {
	return &sessions.Options{
		Path:     "/",
		Domain:   c.Domain,
		MaxAge:   c.Expire,
		Secure:   c.Secure,
		HttpOnly: true,
		SameSite: c.ParseSameSite(),
	}
}

func DefaultCookieConfig() CookieConfig {
	return CookieConfig{
		Prefix:   "nginx-sso",
		Expire:   3600,
		SameSite: "lax",
	}
}
