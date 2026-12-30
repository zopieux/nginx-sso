package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/pkg/errors"
)

func validateRedirectURL(pURL *url.URL, allowedDomain string, requireHTTPS bool) error {
	if pURL.User != nil {
		return fmt.Errorf("userinfo is not allowed in redirect URL")
	}

	if pURL.Opaque != "" {
		return fmt.Errorf("opaque redirect URL is not allowed")
	}

	if pURL.Scheme == "" && pURL.Host == "" {
		if strings.HasPrefix(pURL.Path, "//") || strings.HasPrefix(pURL.Path, "/\\") || strings.Contains(pURL.Path, "\\") {
			return fmt.Errorf("invalid relative redirect path")
		}
		return nil
	}

	scheme := strings.ToLower(pURL.Scheme)
	if requireHTTPS {
		if scheme != "https" {
			return fmt.Errorf("redirect scheme must be https")
		}
	} else if scheme != "http" && scheme != "https" {
		return fmt.Errorf("redirect scheme must be http or https")
	}

	host := strings.ToLower(pURL.Hostname())
	if host == "" {
		return fmt.Errorf("redirect host is empty")
	}

	if allowedDomain != "" {
		dom := strings.ToLower(strings.TrimPrefix(allowedDomain, "."))
		if dom != "" && host != dom && !strings.HasSuffix(host, "."+dom) {
			return fmt.Errorf("redirect host %q is outside allowed domain %q", host, dom)
		}
	}

	return nil
}

func getRedirectURL(r *http.Request, fallback string) (string, error) {
	var (
		params      url.Values
		redirURL    string
		removeParam string
		sessURL     string
	)

	if cookieStore != nil {
		sess, _ := cookieStore.Get(r, strings.Join([]string{mainCfg.Cookie.Prefix, "main"}, "-"))
		if s, ok := sess.Values["go"].(string); ok {
			sessURL = s
		}
	}

	switch {
	case r.URL.Query().Get("rd") != "":
		// We have a GET request with a "rd" query param (K8s ingress-nginx)
		redirURL = r.URL.Query().Get("rd")
		removeParam = "rd"
		params = r.URL.Query()

	case r.URL.Query().Get("go") != "":
		// We have a GET request, use "go" query param
		redirURL = r.URL.Query().Get("go")
		removeParam = "go"
		params = r.URL.Query()

	case r.FormValue("go") != "":
		// We have a POST request, use "go" form value
		redirURL = r.FormValue("go")
		params = url.Values{} // No need to read other form fields

	case sessURL != "":
		redirURL = sessURL
		params = url.Values{}

	default:
		// No URL specified, use specified fallback URL
		return fallback, nil
	}

	// Remove the redirect parameter as it is a parameter for nginx-sso
	if removeParam != "" {
		params.Del(removeParam)
	}

	// Parse given URL to extract attached parameters
	pURL, err := url.Parse(redirURL)
	if err != nil {
		return "", errors.Wrap(err, "parsing redirect URL")
	}

	if err := validateRedirectURL(pURL, mainCfg.Cookie.Domain, mainCfg.Cookie.Secure); err != nil {
		return "", errors.Wrap(err, "validating redirect URL")
	}

	// Transfer parameters from URL to params set
	for k, vs := range pURL.Query() {
		for _, v := range vs {
			params.Add(k, v)
		}
	}

	// Re-add assembled parameters to URL
	pURL.RawQuery = params.Encode()

	return pURL.String(), nil
}
