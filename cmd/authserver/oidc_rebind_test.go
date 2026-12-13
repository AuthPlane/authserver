package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/authplane/authserver/internal/config"
	"github.com/authplane/authserver/internal/domain/user"
	"github.com/authplane/authserver/internal/services"
)

// Startup refusal of an upstream IdP switch and its recovery command, against
// a real SQLite database (A26, A27, A29).

const rebindStoredIssuer = "https://idp-a.example.com"

func writeRebindConfig(t *testing.T, dir, issuer string, enabled bool) string {
	t.Helper()
	y := `server:
  issuer: "http://localhost:0"
  address: "127.0.0.1:0"
storage:
  driver: sqlite
  sqlite:
    path: "` + filepath.Join(dir, "auth.db") + `"
signing:
  key_path: "` + filepath.Join(dir, "keys") + `"
admin:
  enabled: false
oidc:
  enabled: ` + map[bool]string{true: "true", false: "false"}[enabled] + `
  issuer: "` + issuer + `"
  client_id: "authplane"
  client_secret: "s3cret"
  redirect_uri: "http://localhost:0/oidc/callback"
`
	p := filepath.Join(dir, "authserver.yaml")
	if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// seedFederated creates one federated user and stores the binding for
// rebindStoredIssuer.
func seedFederated(t *testing.T, cfg *config.Config) {
	t.Helper()
	ctx := context.Background()
	ds, err := openDataStore(ctx, cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = ds.Close() }()
	if err := ds.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	now := time.Now().UTC()
	if err := ds.User().Create(ctx, &user.User{ID: "fed-1", Name: "Fed", Role: user.RoleUser, Status: user.StatusActive,
		Provider: user.ProviderOIDC, ProviderSub: "sub-1", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := ds.RuntimeSettings().Set(ctx, services.UpstreamBindingKey, "oidc|"+rebindStoredIssuer); err != nil {
		t.Fatalf("set binding: %v", err)
	}
}

func storedBinding(t *testing.T, cfg *config.Config) string {
	t.Helper()
	ds, err := openDataStore(context.Background(), cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = ds.Close() }()
	v, err := ds.RuntimeSettings().Get(context.Background(), services.UpstreamBindingKey)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func checkStart(t *testing.T, cfg *config.Config) error {
	t.Helper()
	ds, err := openDataStore(context.Background(), cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = ds.Close() }()
	return checkUpstreamBindingFor(context.Background(), ds, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func runRebind(t *testing.T, path string, confirm bool) string {
	t.Helper()
	old := cfgFile
	cfgFile = path
	oidcRebindConfirm = confirm
	t.Cleanup(func() { cfgFile = old; oidcRebindConfirm = false })
	var out bytes.Buffer
	oidcRebindCmd.SetOut(&out)
	if err := oidcRebindCmd.RunE(oidcRebindCmd, nil); err != nil {
		t.Fatalf("rebind: %v", err)
	}
	return out.String()
}

func TestOIDCRebind_A26_A29(t *testing.T) {
	dir := t.TempDir()
	path := writeRebindConfig(t, dir, "https://idp-b.example.com", true)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	seedFederated(t, cfg)

	// A26: the server refuses to start against the other upstream. runServe
	// returns before it listens.
	oldCfg := cfgFile
	cfgFile = path
	err = runServe()
	cfgFile = oldCfg
	if err == nil {
		t.Fatal("server started against a switched upstream")
	}
	for _, want := range []string{rebindStoredIssuer, "https://idp-b.example.com", "1 federated user", "authserver oidc rebind"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("startup error lacks %q: %v", want, err)
		}
	}

	// A29: without --confirm nothing changes.
	out := runRebind(t, path, false)
	if !strings.Contains(out, rebindStoredIssuer) || !strings.Contains(out, "idp-b") || !strings.Contains(out, "federated users:     1") {
		t.Errorf("dry run output: %s", out)
	}
	if got := storedBinding(t, cfg); got != "oidc|"+rebindStoredIssuer {
		t.Fatalf("dry run changed the binding to %q", got)
	}
	// With --confirm the binding moves and the next start passes the check.
	runRebind(t, path, true)
	if got := storedBinding(t, cfg); got != "oidc|https://idp-b.example.com" {
		t.Fatalf("binding after rebind = %q", got)
	}
	if err := checkStart(t, cfg); err != nil {
		t.Fatalf("start after rebind: %v", err)
	}
}

func TestOIDCRebind_A27_DisabledLeavesBinding(t *testing.T) {
	dir := t.TempDir()
	path := writeRebindConfig(t, dir, "https://idp-b.example.com", false)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	seedFederated(t, cfg)
	// With OIDC off, serve never runs the check; the rebind command refuses.
	old := cfgFile
	cfgFile = path
	defer func() { cfgFile = old }()
	if err := oidcRebindCmd.RunE(oidcRebindCmd, nil); err == nil || !strings.Contains(err.Error(), "oidc.enabled is false") {
		t.Fatalf("rebind with oidc off: %v", err)
	}
	if got := storedBinding(t, cfg); got != "oidc|"+rebindStoredIssuer {
		t.Fatalf("binding changed to %q", got)
	}
}
