package services

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/authplane/authserver/internal/domain/user"
	"github.com/authplane/authserver/internal/ports/output"
)

// Startup refusal of an upstream IdP switch (R15). Test names
// carry the acceptance ids.

type fakeSettings struct {
	m      map[string]string
	getErr error
	setErr error
	sets   int
}

func (f *fakeSettings) Get(_ context.Context, k string) (string, error) {
	if f.getErr != nil {
		return "", f.getErr
	}
	return f.m[k], nil
}

func (f *fakeSettings) Set(_ context.Context, k, v string) error {
	if f.setErr != nil {
		return f.setErr
	}
	f.sets++
	f.m[k] = v
	return nil
}

type fakeCounter struct {
	n   int
	err error
}

func (f fakeCounter) CountByProvider(_ context.Context, p user.Provider) (int, error) {
	if p != user.ProviderOIDC {
		return 0, errors.New("asked for the wrong provider")
	}
	return f.n, f.err
}

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

func oidcBinding(issuer string) string {
	return UpstreamBinding(output.OIDCConfig{Issuer: issuer})
}

func fbBinding(path, clientID string) string {
	return UpstreamBinding(output.OIDCConfig{Protocol: "oauth2", ClientID: clientID,
		UserinfoEndpoint: "https://graph.facebook.com" + path + "?fields=id,name"})
}

func TestUpstreamBinding_A25_FirstStartStores(t *testing.T) {
	s := &fakeSettings{m: map[string]string{}}
	b := oidcBinding("https://idp-a.example.com")
	if err := CheckUpstreamBinding(context.Background(), s, fakeCounter{}, b, discard); err != nil {
		t.Fatal(err)
	}
	if s.m[UpstreamBindingKey] != b {
		t.Fatalf("stored %q", s.m[UpstreamBindingKey])
	}
	if err := CheckUpstreamBinding(context.Background(), s, fakeCounter{n: 3}, b, discard); err != nil {
		t.Fatalf("same config refused: %v", err)
	}
	if s.sets != 1 {
		t.Fatalf("same binding rewritten (%d sets)", s.sets)
	}
}

func TestUpstreamBinding_A26_SwitchRefused(t *testing.T) {
	for _, tc := range []struct {
		name, stored, configured string
		want                     []string
	}{
		{"issuer", oidcBinding("https://idp-a.example.com"), oidcBinding("https://idp-b.example.com"),
			[]string{"https://idp-a.example.com", "https://idp-b.example.com"}},
		{"oidc to oauth2", oidcBinding("https://idp-a.example.com"), fbBinding("/v21.0/me", "app1"),
			[]string{"https://idp-a.example.com", "https://graph.facebook.com", "app1"}},
		{"client id under oauth2", fbBinding("/v21.0/me", "app1"), fbBinding("/v21.0/me", "app2"),
			[]string{"app1", "app2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &fakeSettings{m: map[string]string{UpstreamBindingKey: tc.stored}}
			err := CheckUpstreamBinding(context.Background(), s, fakeCounter{n: 1}, tc.configured, discard)
			if err == nil {
				t.Fatal("switch accepted")
			}
			for _, w := range append(tc.want, "1 federated user", "authserver oidc rebind", UpstreamBindingDocs) {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error lacks %q: %v", w, err)
				}
			}
			if s.m[UpstreamBindingKey] != tc.stored {
				t.Error("refusal changed the stored binding")
			}
		})
	}
	t.Run("graph version bump is not a switch", func(t *testing.T) {
		if fbBinding("/v21.0/me", "app1") != fbBinding("/v22.0/me", "app1") {
			t.Fatal("path is part of the binding")
		}
		a := UpstreamBinding(output.OIDCConfig{Protocol: "oauth2", ClientID: "x", UserinfoEndpoint: "https://Graph.Facebook.com:443/me"})
		if a != fbBinding("/me", "x") {
			t.Fatalf("host case or default port changed the binding: %q", a)
		}
	})
}

func TestUpstreamBinding_A27_NoFederatedUsersRebinds(t *testing.T) {
	old := oidcBinding("https://idp-a.example.com")
	s := &fakeSettings{m: map[string]string{UpstreamBindingKey: old}}
	b := oidcBinding("https://idp-b.example.com")
	if err := CheckUpstreamBinding(context.Background(), s, fakeCounter{n: 0}, b, discard); err != nil {
		t.Fatal(err)
	}
	if s.m[UpstreamBindingKey] != b {
		t.Fatal("binding not updated")
	}
}

func TestUpstreamBinding_A28_UpgradeStoresCurrent(t *testing.T) {
	s := &fakeSettings{m: map[string]string{}}
	b := fbBinding("/v21.0/me", "app1")
	if err := CheckUpstreamBinding(context.Background(), s, fakeCounter{n: 40}, b, discard); err != nil {
		t.Fatal(err)
	}
	if s.m[UpstreamBindingKey] != b {
		t.Fatal("binding not stored on upgrade")
	}
}

func TestUpstreamBinding_A30_StoreErrorsFailClosed(t *testing.T) {
	b := oidcBinding("https://idp-a.example.com")
	for name, tc := range map[string]struct {
		s *fakeSettings
		c fakeCounter
	}{
		"get":   {&fakeSettings{m: map[string]string{}, getErr: errors.New("db down")}, fakeCounter{}},
		"count": {&fakeSettings{m: map[string]string{}}, fakeCounter{err: errors.New("db down")}},
		"set":   {&fakeSettings{m: map[string]string{}, setErr: errors.New("db down")}, fakeCounter{}},
	} {
		if err := CheckUpstreamBinding(context.Background(), tc.s, tc.c, b, discard); err == nil {
			t.Errorf("%s error: start allowed", name)
		}
	}
}
