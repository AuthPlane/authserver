package oidc_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/authplane/authserver/internal/adapters/oidc"
	"github.com/authplane/authserver/internal/domain"
	"github.com/authplane/authserver/internal/observability"
	"github.com/authplane/authserver/internal/ports/output"
	"github.com/authplane/authserver/internal/ssrf"
)

type loopbackConfig struct{ issuer string }

func (c loopbackConfig) Config(context.Context) (output.OIDCConfig, error) {
	return output.OIDCConfig{Issuer: c.issuer, ClientID: "c", ClientSecret: []byte("s"), RedirectURI: "http://localhost/cb"}, nil
}

type noSecrets struct{}

func (noSecrets) Resolve(context.Context, output.SecretSource) (string, error) { return "s", nil }

// The default client refuses an IdP on loopback with an error serve can
// recognize to name the setting; WithAllowPrivateAddresses lets the same IdP
// be discovered and its JWKS fetched.
func TestValidate_IdPOnLoopback_RefusedByDefault_ReachedWithAllowPrivate(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": srv.URL, "authorization_endpoint": srv.URL + "/authorize",
			"token_endpoint": srv.URL + "/token", "jwks_uri": srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"ES256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","use":"sig","alg":"ES256",` +
			`"x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}`))
	})
	cfg := loopbackConfig{issuer: srv.URL}
	obs := observability.NewNoop()

	err := oidc.New(cfg, noSecrets{}, obs).Validate(context.Background())
	if err == nil {
		t.Fatal("default client reached an IdP on 127.0.0.1; the SSRF guard should refuse it")
	}
	if !errors.Is(err, ssrf.ErrBlockedPrivateIP) {
		t.Errorf("want errors.Is(err, ssrf.ErrBlockedPrivateIP), got %v", err)
	}
	if !errors.Is(err, domain.ErrOIDCUnavailable) {
		t.Errorf("want the error still tagged ErrOIDCUnavailable, got %v", err)
	}

	if err := oidc.New(cfg, noSecrets{}, obs, oidc.WithAllowPrivateAddresses()).Validate(context.Background()); err != nil {
		t.Fatalf("with WithAllowPrivateAddresses, Validate: %v", err)
	}
}

// The option copies the client: a client passed with WithHTTPClient, which may
// be shared, keeps its own transport.
func TestWithAllowPrivateAddresses_DoesNotChangeACallersClient(t *testing.T) {
	shared := &http.Client{}
	_ = oidc.New(loopbackConfig{issuer: "https://idp.example.com"}, noSecrets{}, observability.NewNoop(),
		oidc.WithHTTPClient(shared), oidc.WithAllowPrivateAddresses())
	if shared.Transport != nil {
		t.Fatal("WithAllowPrivateAddresses replaced the transport of the caller's client")
	}
}

// With the setting on, a discovery document that points the JWKS at the cloud
// metadata address is still refused.
func TestValidate_WithAllowPrivate_DiscoveryPointingAtMetadataRefused(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": srv.URL, "authorization_endpoint": srv.URL + "/authorize",
			"token_endpoint": srv.URL + "/token", "jwks_uri": "http://169.254.169.254/latest/meta-data/",
			"id_token_signing_alg_values_supported": []string{"ES256"},
		})
	})
	err := oidc.New(loopbackConfig{issuer: srv.URL}, noSecrets{}, observability.NewNoop(), oidc.WithAllowPrivateAddresses()).
		Validate(context.Background())
	if !errors.Is(err, ssrf.ErrBlockedLinkLocal) {
		t.Fatalf("want ssrf.ErrBlockedLinkLocal for a JWKS on the metadata address, got %v", err)
	}
}

// With the setting on, the relaxed client still refuses redirects: a
// discovery request answered with a 302 to another private server never
// reaches it, so the relaxation cannot be steered to an address the operator
// did not configure.
func TestValidate_WithAllowPrivate_RedirectNotFollowed(t *testing.T) {
	var hit atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
	}))
	defer src.Close()

	err := oidc.New(loopbackConfig{issuer: src.URL}, noSecrets{}, observability.NewNoop(), oidc.WithAllowPrivateAddresses()).
		Validate(context.Background())
	if err == nil {
		t.Fatal("Validate succeeded although discovery answered with a redirect")
	}
	if hit.Load() {
		t.Fatal("the relaxed client followed a redirect to another server")
	}
}
