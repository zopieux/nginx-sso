package simple

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	yaml "gopkg.in/yaml.v3"

	"github.com/gorilla/sessions"

	"github.com/Luzifer/nginx-sso/plugins"
)

type AuthSimple struct {
	EnableBasicAuth bool                           `yaml:"enable_basic_auth"`
	Users           map[string]string              `yaml:"users"`
	Groups          map[string][]string            `yaml:"groups"`
	MFA             map[string][]plugins.MFAConfig `yaml:"mfa"`

	cookie      plugins.CookieConfig
	cookieStore *sessions.CookieStore
	dummyHash   []byte
	now         func() time.Time
}

func New(cs *sessions.CookieStore) *AuthSimple {
	return &AuthSimple{
		cookieStore: cs,
		now:         time.Now,
	}
}

// AuthenticatorID needs to return an unique string to identify
// this special authenticator
func (a AuthSimple) AuthenticatorID() string { return "simple" }

// Configure loads the configuration for the Authenticator from the
// global config.yaml file which is passed as a byte-slice.
// If no configuration for the Authenticator is supplied the function
// needs to return the plugins.ErrProviderUnconfigured
func (a *AuthSimple) Configure(yamlSource []byte) error {
	envelope := struct {
		Cookie    plugins.CookieConfig `yaml:"cookie"`
		Providers struct {
			Simple *AuthSimple `yaml:"simple"`
		} `yaml:"providers"`
	}{}

	envelope.Cookie = plugins.DefaultCookieConfig()

	if err := yaml.Unmarshal(yamlSource, &envelope); err != nil {
		return err
	}

	if envelope.Providers.Simple == nil {
		return plugins.ErrProviderUnconfigured
	}

	a.EnableBasicAuth = envelope.Providers.Simple.EnableBasicAuth
	a.Users = envelope.Providers.Simple.Users
	a.Groups = envelope.Providers.Simple.Groups
	a.MFA = envelope.Providers.Simple.MFA

	a.cookie = envelope.Cookie
	if a.now == nil {
		a.now = time.Now
	}

	maxCost := bcrypt.DefaultCost
	for _, hash := range a.Users {
		if cost, err := bcrypt.Cost([]byte(hash)); err == nil && cost > maxCost {
			maxCost = cost
		}
	}
	dummy, err := bcrypt.GenerateFromPassword([]byte("dummy-password-for-timing"), maxCost)
	if err != nil {
		return err
	}
	a.dummyHash = dummy

	return nil
}

func (a AuthSimple) currentTime() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

func (a AuthSimple) verifyPassword(username, password string) bool {
	hash, ok := a.Users[username]
	if !ok {
		if len(a.dummyHash) > 0 {
			_ = bcrypt.CompareHashAndPassword(a.dummyHash, []byte(password))
		}
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// DetectUser is used to detect a user without a login form from
// a cookie, header or other methods
// If no user was detected the plugins.ErrNoValidUserFound needs to be
// returned
func (a AuthSimple) DetectUser(res http.ResponseWriter, r *http.Request) (string, []string, error) {
	var user string

	if a.EnableBasicAuth {
		if basicUser, basicPass, ok := r.BasicAuth(); ok {
			if a.verifyPassword(basicUser, basicPass) {
				user = basicUser
			}
		}
	}

	if user == "" {
		sess, err := a.cookieStore.Get(r, strings.Join([]string{a.cookie.Prefix, a.AuthenticatorID()}, "-"))
		if err != nil {
			return "", nil, plugins.ErrNoValidUserFound
		}

		var ok bool
		user, ok = sess.Values["user"].(string)
		if !ok {
			return "", nil, plugins.ErrNoValidUserFound
		}

		nowUnix := a.currentTime().Unix()
		maxLifetime := a.cookie.MaxLifetime
		if maxLifetime <= 0 {
			maxLifetime = a.cookie.Expire
		}

		issuedAt, ok := sess.Values["issued_at"].(int64)
		if !ok {
			issuedAt = nowUnix
			sess.Values["issued_at"] = issuedAt
		}

		opts := a.cookie.GetSessionOpts()
		if maxLifetime > 0 {
			remaining := int(int64(maxLifetime) - (nowUnix - issuedAt))
			if remaining <= 0 {
				return "", nil, plugins.ErrNoValidUserFound
			}
			if opts.MaxAge <= 0 || opts.MaxAge > remaining {
				opts.MaxAge = remaining
			}
		}

		sess.Options = opts
		if err := sess.Save(r, res); err != nil {
			return "", nil, err
		}
	}

	groups := []string{}
	for group, users := range a.Groups {
		if slices.Contains(users, user) {
			groups = append(groups, group)
		}
	}

	return user, groups, nil
}

// Login is called when the user submits the login form and needs
// to authenticate the user or throw an error. If the user has
// successfully logged in the persistent cookie should be written
// in order to use DetectUser for the next login.
// If the user did not login correctly the plugins.ErrNoValidUserFound
// needs to be returned
func (a AuthSimple) Login(res http.ResponseWriter, r *http.Request) (string, []plugins.MFAConfig, error) {
	if r.Method != http.MethodPost {
		return "", nil, plugins.ErrNoValidUserFound
	}

	username := r.PostFormValue(strings.Join([]string{a.AuthenticatorID(), "username"}, "-"))
	password := r.PostFormValue(strings.Join([]string{a.AuthenticatorID(), "password"}, "-"))

	if !a.verifyPassword(username, password) {
		return "", nil, plugins.ErrNoValidUserFound
	}

	sess, _ := a.cookieStore.Get(r, strings.Join([]string{a.cookie.Prefix, a.AuthenticatorID()}, "-")) // #nosec G104 - On error empty session is returned
	sess.Options = a.cookie.GetSessionOpts()
	sess.Values["user"] = username
	sess.Values["issued_at"] = a.currentTime().Unix()
	return username, a.MFA[username], sess.Save(r, res)
}

// LoginFields needs to return the fields required for this login
// method. If no login using this method is possible the function
// needs to return nil.
func (a AuthSimple) LoginFields() (fields []plugins.LoginField) {
	return []plugins.LoginField{
		{
			Label:       "Username",
			Name:        "username",
			Placeholder: "Username",
			Type:        "text",
		},
		{
			Label:       "Password",
			Name:        "password",
			Placeholder: "****",
			Type:        "password",
		},
	}
}

// Logout is called when the user visits the logout endpoint and
// needs to destroy any persistent stored cookies
func (a AuthSimple) Logout(res http.ResponseWriter, r *http.Request) (err error) {
	sess, _ := a.cookieStore.Get(r, strings.Join([]string{a.cookie.Prefix, a.AuthenticatorID()}, "-")) // #nosec G104 - On error empty session is returned
	sess.Options = a.cookie.GetSessionOpts()
	sess.Options.MaxAge = -1 // Instant delete
	return sess.Save(r, res)
}

// SupportsMFA returns the MFA detection capabilities of the login
// provider. If the provider can provide mfaConfig objects from its
// configuration return true. If this is true the login interface
// will display an additional field for this provider for the user
// to fill in their MFA token.
func (a AuthSimple) SupportsMFA() bool { return true }
