package main

import (
	"strings"
	"testing"

	"github.com/flosch/pongo2"

	"github.com/Luzifer/nginx-sso/plugins"
)

func TestLoginTemplateNoCDNAndEscapesGo(t *testing.T) {
	tpl, err := pongo2.FromFile("frontend/index.html")
	if err != nil {
		t.Fatalf("parsing template failed: %v", err)
	}

	cfg := defaultMainConfig()
	cfg.Login.Title = "Login to example.com"
	cfg.Login.DefaultMethod = "simple"
	cfg.Login.Names = map[string]string{"simple": "Username, password"}

	active := map[string][]plugins.LoginField{
		"simple": {
			{Label: "Username", Name: "username", Placeholder: "Username", Type: "text"},
			{Label: "Password", Name: "password", Placeholder: "****", Type: "password"},
		},
	}

	prevCfg := mainCfg
	mainCfg = cfg
	defer func() { mainCfg = prevCfg }()

	maliciousGo := `https://example.com/" onmouseover="alert(1)`
	rendered, err := tpl.Execute(pongo2.Context{
		"active_methods": active,
		"methods":        buildLoginMethods(active),
		"go":             maliciousGo,
		"login":          cfg.Login,
	})
	if err != nil {
		t.Fatalf("rendering template failed: %v", err)
	}

	lower := strings.ToLower(rendered)
	for _, forbidden := range []string{"cdn.", "<link ", "jquery", "bootstrap", "vue", "<script>"} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("single-method rendered page unexpectedly contains %q", forbidden)
		}
	}

	if strings.Contains(rendered, `onmouseover="alert(1)`) {
		t.Errorf("go parameter was not HTML-escaped in rendered output")
	}
	if !strings.Contains(rendered, `value="https://example.com/&quot; onmouseover=&quot;alert(1)"`) {
		t.Errorf("expected HTML-escaped go attribute in rendered output")
	}
}

func TestLoginTemplateLoggedInView(t *testing.T) {
	tpl, err := pongo2.FromFile("frontend/index.html")
	if err != nil {
		t.Fatalf("parsing template failed: %v", err)
	}

	cfg := defaultMainConfig()
	cfg.Login.Title = "Login to example.com"

	rendered, err := tpl.Execute(pongo2.Context{
		"logged_in_user":   `alice<script>`,
		"logged_in_groups": "media, root",
		"login":            cfg.Login,
	})
	if err != nil {
		t.Fatalf("rendering logged-in template failed: %v", err)
	}

	if !strings.Contains(rendered, `Logged in as <strong>alice&lt;script&gt;</strong>`) {
		t.Errorf("expected escaped logged_in_user in rendered output")
	}
	if !strings.Contains(rendered, `Groups: media, root`) {
		t.Errorf("expected groups list in rendered output")
	}
	if !strings.Contains(rendered, `action="/logout"`) {
		t.Errorf("expected logout form in rendered output")
	}
	if strings.Contains(strings.ToLower(rendered), "<input") {
		t.Errorf("did not expect input element in logged-in view")
	}
	if strings.Contains(strings.ToLower(rendered), "<script>") {
		t.Errorf("did not expect script tag in logged-in view")
	}
}
