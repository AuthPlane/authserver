package config

import (
	"strings"
	"testing"
)

// oidc.allow_private_addresses turns off SSRF address filtering for the
// upstream IdP, so a config that does not mention it must come back false.
func TestOIDCAllowPrivateAddresses_DefaultsFalse(t *testing.T) {
	if DefaultConfig().OIDC.AllowPrivateAddresses {
		t.Error("oidc.allow_private_addresses must default to false: it disables SSRF address filtering")
	}
}

func TestOIDCAllowPrivateAddresses_YAML(t *testing.T) {
	path := writeTempYAML(t, `server:
  issuer: "http://localhost:9000"
admin:
  api_key: "fake-very-strong-admin-key-for-tests"
oidc:
  allow_private_addresses: true
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !cfg.OIDC.AllowPrivateAddresses {
		t.Error("oidc.allow_private_addresses: true was not decoded")
	}
}

func TestOIDCAllowPrivateAddresses_EnvOverride(t *testing.T) {
	t.Setenv("AUTHPLANE_OIDC_ALLOW_PRIVATE_ADDRESSES", "true")
	cfg := OIDCConfig{}
	loadOIDCFromEnv(&cfg)
	if !cfg.AllowPrivateAddresses {
		t.Error("AUTHPLANE_OIDC_ALLOW_PRIVATE_ADDRESSES=true did not set AllowPrivateAddresses")
	}
}

// An upstream issuer on localhost or a literal private address passes every
// other check but is refused by the SSRF guard at the startup discovery fetch.
// Validation catches it first and names the setting. The setting is allowed
// with a production server.issuer: an in-cluster IdP is the case it exists for,
// and the addresses come from the operator, not from a caller.
func TestValidate_OIDCIssuerOnAPrivateAddress(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		serverIssuer string
		oidcIssuer   string
		allowPrivate bool
		wantErr      bool
	}{
		{"localhost IdP without the setting", "http://localhost:9000", "http://localhost:8080/realms/dev", false, true},
		{"localhost IdP with the setting", "http://localhost:9000", "http://localhost:8080/realms/dev", true, false},
		{"loopback IP IdP without the setting", "http://localhost:9000", "https://127.0.0.1:9443", false, true},
		{"RFC 1918 IdP without the setting", "https://auth.example.com", "https://10.0.0.5", false, true},
		{"in-cluster RFC 1918 IdP with the setting, production issuer", "https://auth.example.com", "https://10.0.0.5", true, false},
		{"link-local metadata address without the setting", "https://auth.example.com", "https://169.254.169.254", false, true},
		{"public IdP on the default", "https://auth.example.com", "https://idp.example.com", false, false},
		// A name is not resolved at validation; the startup fetch names the
		// setting if it resolves to a private address.
		{"in-cluster service name on the default", "https://auth.example.com", "https://keycloak.auth.svc", false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cfg := DefaultConfig()
			cfg.Server.Issuer = tc.serverIssuer
			cfg.Session.Secret = "fake-sufficiently-long-session-secret"
			cfg.Session.Secure = !isLocalhostIssuer(tc.serverIssuer)
			cfg.OIDC.Enabled = true
			cfg.OIDC.Issuer = tc.oidcIssuer
			cfg.OIDC.ClientID = "authplane"
			cfg.OIDC.ClientSecret = "fake-upstream-secret"
			cfg.OIDC.RedirectURI = strings.TrimSuffix(tc.serverIssuer, "/") + "/oidc/callback"
			cfg.OIDC.AllowPrivateAddresses = tc.allowPrivate

			err := cfg.Validate()
			mentions := err != nil && strings.Contains(err.Error(), "oidc.allow_private_addresses")

			if tc.wantErr && !mentions {
				t.Errorf("expected an error naming oidc.allow_private_addresses, got: %v", err)
			}
			if !tc.wantErr && mentions {
				t.Errorf("unexpected oidc.allow_private_addresses error: %v", err)
			}
		})
	}
}

// Under oidc.protocol oauth2 the three configured endpoints are checked as
// literals. With oidc.allow_private_addresses a private or loopback IP is
// accepted there too, but a link-local one (the cloud metadata range) never
// is. The issuer is only a display label under oauth2, so the private-issuer
// check does not apply to it.
func TestValidate_OAuth2EndpointsWithAllowPrivateAddresses(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		endpoint     string
		allowPrivate bool
		wantErr      string
	}{
		{"RFC 1918 refused by default", "https://10.0.0.5/token", false, "private or loopback"},
		{"RFC 1918 accepted with the setting", "https://10.0.0.5/token", true, ""},
		{"loopback accepted with the setting", "https://127.0.0.1:8443/token", true, ""},
		{"metadata IP refused with the setting", "https://169.254.169.254/token", true, "link-local"},
		{"IPv6 link-local refused with the setting", "https://[fe80::1]/token", true, "link-local"},
		{"public host unaffected", "https://graph.example.com/token", true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := validOAuth2()
			c.OIDC.AllowPrivateAddresses = tc.allowPrivate
			c.OIDC.TokenEndpoint = tc.endpoint
			got := oidcErrs(c)
			if tc.wantErr == "" && got != "" {
				t.Fatalf("unexpected errors: %s", got)
			}
			if tc.wantErr != "" && !strings.Contains(got, tc.wantErr) {
				t.Fatalf("want an error containing %q, got: %q", tc.wantErr, got)
			}
		})
	}
}

func TestValidate_OAuth2IssuerLabelIsNotCheckedForPrivateAddress(t *testing.T) {
	t.Parallel()
	c := validOAuth2()
	c.Server.Issuer = "http://localhost:9000"
	c.Session.Secret = strings.Repeat("s", 32)
	c.OIDC.Issuer = "http://localhost:8080"
	err := c.Validate()
	if err != nil && strings.Contains(err.Error(), "allow_private_addresses") {
		t.Fatalf("oauth2 issuer is a label and must not need the setting: %v", err)
	}
}

// The setting never opens the cloud metadata range: an issuer on a literal
// link-local address is refused with it on.
func TestValidate_OIDCIssuerLinkLocalRefusedWithAllowPrivateAddresses(t *testing.T) {
	t.Parallel()
	cfg := DefaultConfig()
	cfg.Server.Issuer = "http://localhost:9000"
	cfg.OIDC.Enabled = true
	cfg.OIDC.Issuer = "http://169.254.169.254"
	cfg.OIDC.ClientID = "c"
	cfg.OIDC.ClientSecret = "s"
	cfg.OIDC.RedirectURI = "http://localhost:9000/oidc/callback"
	cfg.OIDC.AllowPrivateAddresses = true
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "link-local") {
		t.Fatalf("want a link-local refusal, got %v", err)
	}
}
