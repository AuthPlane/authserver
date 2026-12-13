package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Plain OAuth 2.0 upstream login (oidc.protocol: oauth2): config validation.
// Test names carry the acceptance ids of the plain OAuth 2.0 login spec.

// facebookRecipe returns the oidc: block of the Facebook recipe in
// docs/guides/federation/facebook.md. A19 guards the docs with it.
func facebookRecipe(t *testing.T) string {
	t.Helper()
	return recipeBlock(t, "facebook.md")
}

// recipeBlock returns the oidc: block of a recipe in docs/guides/federation
// (the first yaml block that holds a line "oidc:"), indented as loadOIDC
// expects.
func recipeBlock(t *testing.T, file string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "guides", "federation", file))
	if err != nil {
		t.Fatalf("read recipe: %v", err)
	}
	for _, block := range strings.Split(string(raw), "```yaml\n")[1:] {
		body := block[:strings.Index(block, "```")]
		lines := strings.Split(body, "\n")
		var out []string
		inOIDC := false
		for _, l := range lines {
			if strings.HasPrefix(l, "#") {
				continue
			}
			if l == "oidc:" {
				inOIDC = true
				continue
			}
			if inOIDC && l != "" {
				out = append(out, l)
			}
		}
		if inOIDC {
			return strings.Join(out, "\n") + "\n"
		}
	}
	t.Fatalf("no oidc: yaml block in %s", file)
	return ""
}

func loadOIDC(t *testing.T, oidcBlock string) (*Config, error) {
	t.Helper()
	path := writeTempYAML(t, `server:
  issuer: "https://auth.example.com"
session:
  secret: "0123456789abcdef0123456789abcdef"
  secure: true
admin:
  api_key: "a-very-strong-admin-key-for-tests"
oidc:
`+oidcBlock)
	t.Setenv("CONNECTOR_FACEBOOK_APP_SECRET", "s3cret")
	t.Setenv("CONNECTOR_GITHUB_CLIENT_SECRET", "s3cret")
	t.Setenv("CONNECTOR_UPSTREAM_SECRET", "s3cret")
	return Load(path)
}

func validOAuth2() Config {
	c := Config{}
	c.Server.Issuer = "https://auth.example.com"
	c.OIDC = OIDCConfig{
		Enabled:               true,
		Protocol:              OIDCProtocolOAuth2,
		ClientID:              "id",
		ClientSecret:          "secret",
		RedirectURI:           "https://auth.example.com/oidc/callback",
		AuthorizationEndpoint: "https://www.facebook.com/v21.0/dialog/oauth",
		TokenEndpoint:         "https://graph.facebook.com/v21.0/oauth/access_token",
		UserinfoEndpoint:      "https://graph.facebook.com/v21.0/me?fields=id,name,email",
		Claims:                OIDCClaimsConfig{Subject: "id"},
	}
	return c
}

func oidcErrs(c Config) string {
	var b strings.Builder
	for _, e := range c.validateOIDCProtocol() {
		b.WriteString(e.Error())
		b.WriteString("\n")
	}
	return b.String()
}

func TestOIDCOAuth2_A19_RecipeValidates(t *testing.T) {
	recipe := facebookRecipe(t)
	cfg, err := loadOIDC(t, recipe)
	if err != nil {
		t.Fatalf("recipe refused: %v", err)
	}
	if !cfg.OIDC.IsOAuth2() || cfg.OIDC.Claims.Subject != "id" || !cfg.OIDC.UserinfoAppsecretProof ||
		cfg.OIDC.TokenEndpointAuthMethod != "client_secret_post" {
		t.Fatalf("recipe decoded wrong: %+v", cfg.OIDC)
	}
	_, err = loadOIDC(t, strings.Replace(recipe, "subject: id", "subject: email", 1))
	if err == nil || !strings.Contains(err.Error(), "oidc.claims.subject") {
		t.Fatalf("subject: email accepted: %v", err)
	}
}

// The generic oauth2 page and the GitHub page must load as shown, with the
// provider's id member as the subject.
func TestOIDCOAuth2_A19_OtherRecipes(t *testing.T) {
	for _, tc := range []struct{ file, method string }{
		{"oauth2.md", "client_secret_post"},
		{"github.md", "client_secret_post"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			cfg, err := loadOIDC(t, recipeBlock(t, tc.file))
			if err != nil {
				t.Fatalf("recipe refused: %v", err)
			}
			if !cfg.OIDC.IsOAuth2() || cfg.OIDC.Claims.Subject != "id" ||
				cfg.OIDC.TokenEndpointAuthMethod != tc.method || cfg.OIDC.UserinfoAppsecretProof {
				t.Fatalf("recipe decoded wrong: %+v", cfg.OIDC)
			}
		})
	}
}

func TestOIDCOAuth2_A2_Protocol(t *testing.T) {
	c := validOAuth2()
	if e := oidcErrs(c); e != "" {
		t.Fatalf("valid oauth2 refused: %s", e)
	}
	c.OIDC.Protocol = "saml"
	e := oidcErrs(c)
	for _, want := range []string{"oidc.protocol", `"oidc"`, `"oauth2"`} {
		if !strings.Contains(e, want) {
			t.Errorf("error %q lacks %s", e, want)
		}
	}
}

func TestOIDCOAuth2_A3_EndpointsRequired(t *testing.T) {
	for _, name := range []string{"authorization_endpoint", "token_endpoint", "userinfo_endpoint"} {
		c := validOAuth2()
		switch name {
		case "authorization_endpoint":
			c.OIDC.AuthorizationEndpoint = ""
		case "token_endpoint":
			c.OIDC.TokenEndpoint = ""
		case "userinfo_endpoint":
			c.OIDC.UserinfoEndpoint = ""
		}
		if e := oidcErrs(c); !strings.Contains(e, "oidc."+name) {
			t.Errorf("%s unset: errors %q", name, e)
		}
	}
}

func TestOIDCOAuth2_A4_EndpointURLs(t *testing.T) {
	bad := []string{
		"http://graph.example.com/token",
		"https://10.0.0.5/token",
		"https://127.0.0.1/token",
		"https://169.254.169.254/token",
		"https://graph.example.com/token#frag",
		"/relative/token",
	}
	for _, u := range bad {
		c := validOAuth2()
		c.OIDC.TokenEndpoint = u
		if e := oidcErrs(c); !strings.Contains(e, "oidc.token_endpoint") {
			t.Errorf("%s accepted", u)
		}
	}
	for _, u := range []string{"http://localhost:8080/token", "http://127.0.0.1:8080/token", "https://graph.example.com/token"} {
		c := validOAuth2()
		c.OIDC.TokenEndpoint = u
		if e := oidcErrs(c); e != "" {
			t.Errorf("%s refused: %s", u, e)
		}
	}
	// The localhost exception belongs to the endpoint's own host, never to
	// server.issuer.
	c := validOAuth2()
	c.Server.Issuer = "http://localhost:9000"
	c.OIDC.TokenEndpoint = "http://graph.example.com/token"
	if e := oidcErrs(c); !strings.Contains(e, "oidc.token_endpoint") {
		t.Error("localhost server.issuer let a plain-http endpoint through")
	}
}

func TestOIDCOAuth2_A6_ClaimSubject(t *testing.T) {
	c := validOAuth2()
	if e := oidcErrs(c); e != "" {
		t.Fatalf("subject id refused: %s", e)
	}
	for _, tc := range []struct{ subject, name string }{
		{"user.id", ""}, {"email", ""}, {"name", ""}, {"login", "login"}, {"username", ""},
		{"preferred_username", ""}, {"nickname", ""}, {"Email", ""}, {"screen_name", ""}, {"a[0]", ""}, {"", ""}, // "" defaults to sub: fine
	} {
		cc := validOAuth2()
		cc.OIDC.Claims.Subject, cc.OIDC.Claims.Name = tc.subject, tc.name
		e := oidcErrs(cc)
		if tc.subject == "" {
			if e != "" {
				t.Errorf("default subject refused: %s", e)
			}
			continue
		}
		if !strings.Contains(e, "oidc.claims.subject") {
			t.Errorf("subject %q accepted", tc.subject)
		}
	}
	c = validOAuth2()
	c.OIDC.Claims.Email = "uid"
	c.OIDC.Claims.Subject = "uid"
	if e := oidcErrs(c); !strings.Contains(e, "oidc.claims.subject") {
		t.Error("subject equal to claims.email accepted")
	}
}

func TestOIDCOAuth2_A7_AuthMethod(t *testing.T) {
	for _, m := range []string{"", "client_secret_basic", "client_secret_post"} {
		c := validOAuth2()
		c.OIDC.TokenEndpointAuthMethod = m
		if e := oidcErrs(c); e != "" {
			t.Errorf("%q refused: %s", m, e)
		}
	}
	c := validOAuth2()
	c.OIDC.TokenEndpointAuthMethod = "private_key_jwt"
	if e := oidcErrs(c); !strings.Contains(e, "oidc.token_endpoint_auth_method") {
		t.Error("private_key_jwt accepted")
	}
}

func TestOIDCOAuth2_A9_CrossProtocolSettings(t *testing.T) {
	c := validOAuth2()
	c.OIDC.Protocol = ""
	c.OIDC.Issuer = "https://idp.example.com"
	c.OIDC.AuthorizationEndpoint, c.OIDC.TokenEndpoint, c.OIDC.Claims = "", "", OIDCClaimsConfig{}
	e := oidcErrs(c)
	if !strings.Contains(e, "oidc.userinfo_endpoint") || !strings.Contains(e, "protocol oidc") {
		t.Errorf("userinfo_endpoint under oidc: %q", e)
	}
	c.OIDC.UserinfoEndpoint = ""
	c.OIDC.UserinfoAppsecretProof = true
	if e := oidcErrs(c); !strings.Contains(e, "oidc.userinfo_appsecret_proof") {
		t.Errorf("appsecret proof under oidc: %q", e)
	}

	c = validOAuth2()
	c.OIDC.ConnectorID = "github"
	if e := oidcErrs(c); !strings.Contains(e, "oidc.connector_id") {
		t.Errorf("connector_id under oauth2: %q", e)
	}
	c = validOAuth2()
	c.OIDC.IncludeGroupsScope = true
	if e := oidcErrs(c); e != "" {
		t.Errorf("include_groups_scope under oauth2 refused: %s", e)
	}
	// Disabled: leftovers are not checked, but a bad protocol value still is.
	c = validOAuth2()
	c.OIDC.Enabled = false
	c.OIDC.Protocol = ""
	if e := oidcErrs(c); e != "" {
		t.Errorf("disabled block refused: %s", e)
	}
}

func TestOIDCOAuth2_A24_UserinfoQuery(t *testing.T) {
	for _, u := range []string{
		"https://graph.facebook.com/v21.0/me?fields=id&access_token=x",
		"https://graph.facebook.com/v21.0/me?fields=id&appsecret_proof=y",
	} {
		c := validOAuth2()
		c.OIDC.UserinfoEndpoint = u
		if e := oidcErrs(c); !strings.Contains(e, "oidc.userinfo_endpoint") {
			t.Errorf("%s accepted", u)
		}
	}
}

func TestOIDCOAuth2_A1_IssuerRules(t *testing.T) {
	// oauth2: issuer optional, and an http issuer is only a label.
	c := validOAuth2()
	c.OIDC.Issuer = ""
	if err := c.Validate(); err != nil && strings.Contains(err.Error(), "oidc.issuer") {
		t.Errorf("oauth2 without issuer: %v", err)
	}
	// oidc (default): issuer still required.
	c.OIDC = OIDCConfig{Enabled: true, ClientID: "id", ClientSecret: "s", RedirectURI: "https://auth.example.com/cb"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "oidc.issuer is required") {
		t.Errorf("oidc without issuer: %v", err)
	}
}

func TestOIDCOAuth2_Env(t *testing.T) {
	for k, v := range map[string]string{
		"AUTHPLANE_OIDC_PROTOCOL":                   "oauth2",
		"AUTHPLANE_OIDC_AUTHORIZATION_ENDPOINT":     "https://a.example.com/auth",
		"AUTHPLANE_OIDC_TOKEN_ENDPOINT":             "https://a.example.com/token",
		"AUTHPLANE_OIDC_USERINFO_ENDPOINT":          "https://a.example.com/me",
		"AUTHPLANE_OIDC_TOKEN_ENDPOINT_AUTH_METHOD": "client_secret_post",
		"AUTHPLANE_OIDC_USERINFO_APPSECRET_PROOF":   "true",
		"AUTHPLANE_OIDC_CLAIMS_SUBJECT":             "id",
		"AUTHPLANE_OIDC_CLAIMS_EMAIL":               "mail",
		"AUTHPLANE_OIDC_CLAIMS_NAME":                "display",
	} {
		t.Setenv(k, v)
	}
	var c OIDCConfig
	loadOIDCFromEnv(&c)
	if c.Protocol != "oauth2" || c.AuthorizationEndpoint == "" || c.TokenEndpoint == "" || c.UserinfoEndpoint == "" ||
		c.TokenEndpointAuthMethod != "client_secret_post" || !c.UserinfoAppsecretProof ||
		c.Claims != (OIDCClaimsConfig{Subject: "id", Email: "mail", Name: "display"}) {
		t.Fatalf("env not read: %+v", c)
	}
}
