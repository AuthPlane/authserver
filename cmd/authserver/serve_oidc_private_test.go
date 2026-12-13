package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// An upstream IdP on a private address (here 127.0.0.1, as Keycloak or Dex on
// a ClusterIP would be) through the real serve wiring: refused at startup
// without oidc.allow_private_addresses, with an error that names the setting;
// reached (discovery fetched, startup goes on) with it. The server's own
// listen address is held by another listener so a start that gets past the
// OIDC setup returns there instead of serving.
func TestServe_IdPOnPrivateAddress(t *testing.T) {
	var discoveryHits atomic.Int32
	mux := http.NewServeMux()
	idp := httptest.NewServer(mux)
	defer idp.Close()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		discoveryHits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": idp.URL, "authorization_endpoint": idp.URL + "/authorize",
			"token_endpoint": idp.URL + "/token", "jwks_uri": idp.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"ES256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","use":"sig","alg":"ES256",` +
			`"x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}`))
	})

	busy, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()

	start := func(t *testing.T, allowPrivate bool) error {
		t.Helper()
		dir := t.TempDir()
		y := `server:
  issuer: "http://localhost:0"
  address: "` + busy.Addr().String() + `"
storage:
  driver: sqlite
  sqlite:
    path: "` + filepath.Join(dir, "auth.db") + `"
signing:
  key_path: "` + filepath.Join(dir, "keys") + `"
admin:
  enabled: false
oidc:
  enabled: true
  issuer: "` + idp.URL + `"
  client_id: "authplane"
  client_secret: "s3cret"
  redirect_uri: "http://localhost:0/oidc/callback"
  allow_private_addresses: ` + map[bool]string{true: "true", false: "false"}[allowPrivate] + `
`
		p := filepath.Join(dir, "authserver.yaml")
		if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
		old := cfgFile
		cfgFile = p
		defer func() { cfgFile = old }()
		return runServe()
	}

	t.Run("refused without the setting", func(t *testing.T) {
		err := start(t, false)
		if err == nil || !strings.Contains(err.Error(), "oidc.allow_private_addresses") {
			t.Fatalf("want a startup error naming oidc.allow_private_addresses, got %v", err)
		}
		if n := discoveryHits.Load(); n != 0 {
			t.Fatalf("the IdP was contacted %d times without the setting", n)
		}
	})

	t.Run("reached with the setting", func(t *testing.T) {
		err := start(t, true)
		if discoveryHits.Load() == 0 {
			t.Fatalf("the IdP's discovery document was never fetched; startup error: %v", err)
		}
		if err != nil && (strings.Contains(err.Error(), "OIDC") || strings.Contains(err.Error(), "ssrf")) {
			t.Fatalf("startup failed at the OIDC setup: %v", err)
		}
		t.Logf("startup stopped after the OIDC setup at: %v", err)
		if err == nil {
			t.Fatal("serve returned no error although its listen address was taken")
		}
	})
}
