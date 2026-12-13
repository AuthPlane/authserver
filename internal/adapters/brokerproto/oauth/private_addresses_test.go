package oauth

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/authplane/authserver/internal/domain/resource"
	"github.com/authplane/authserver/internal/ssrf"
)

// connect.allow_private_addresses: the pre-flight lets a provider on a
// private network through, but never link-local (cloud metadata).
func TestCheckExternalURL_AllowPrivateAddresses(t *testing.T) {
	private := []string{
		"http://127.0.0.1:8080/token",
		"http://[::1]/token",
		"https://10.0.0.5/token",
		"https://172.16.3.4/token",
		"https://192.168.1.10/token",
		"https://100.64.0.1/token", // CGNAT
		"https://[fd00::10]/token", // ULA
	}
	for _, u := range private {
		if err := checkExternalURL(u, false, false); err == nil {
			t.Errorf("%s: refused by default: got nil error", u)
		}
		if err := checkExternalURL(u, false, true); err != nil {
			t.Errorf("%s: with allow_private_addresses: unexpected error %v", u, err)
		}
	}
	linkLocal := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://[fe80::1]/token",
		"http://[fd00:ec2::254]/",
		"http://100.100.100.200/", // Alibaba Cloud metadata inside CGNAT
		"http://0.0.0.0/token",
		"http://[64:ff9b::a9fe:a9fe]/", // NAT64-wrapped 169.254.169.254
	}
	for _, u := range linkLocal {
		for _, allowLoopback := range []bool{false, true} {
			for _, allowPrivate := range []bool{false, true} {
				if err := checkExternalURL(u, allowLoopback, allowPrivate); err == nil {
					t.Errorf("%s (loopback=%v private=%v): want refusal, got nil", u, allowLoopback, allowPrivate)
				}
			}
		}
	}
	if err := checkExternalURL("http://169.254.169.254/", false, true); !errors.Is(err, ssrf.ErrBlockedLinkLocal) || ssrfBlockKind(err) != "link_local" {
		t.Errorf("metadata refusal should wrap ErrBlockedLinkLocal: %v", err)
	}
	if err := checkExternalURL("https://gitlab.example.com/oauth/token", false, false); err != nil {
		t.Errorf("hostname: unexpected error %v", err)
	}
}

// The option reaches every call the adapter makes: code exchange on the
// connect callback, refresh on vend, and revoke.
func TestOAuthAdapter_PrivateProvider_OnlyWithOption(t *testing.T) {
	ctx := context.Background()
	r := mustResource(resource.Scope{Name: "repo:read", Upstream: "read_repository"})

	t.Run("refused by default", func(t *testing.T) {
		fu := newFakeUpstream(t, jsonTokenResponder(map[string]any{
			"access_token": "atk", "refresh_token": "rtk", "expires_in": 3600,
		}))
		a := New(fu.server.Client(), &stubSecretResolver{secret: "s"})
		prov := mustProvider(t, fu.configBytes(t, nil, "standard"))
		pending := &resource.ConnectPendingState{ID: "st", UserID: "u", ProviderID: prov.ID, ResourceID: r.ID, CodeVerifier: "v"}
		_, _, err := a.HandleCallback(ctx, prov, r, "code", "", pending)
		if err == nil {
			t.Fatal("HandleCallback to 127.0.0.1 without the option: want error, got nil")
		}
		if !errors.Is(err, ssrf.ErrBlockedPrivateIP) || !strings.Contains(err.Error(), "connect.allow_private_addresses") {
			t.Errorf("refusal should wrap ErrBlockedPrivateIP and name the setting: %v", err)
		}
		if ssrfBlockKind(err) != "private" {
			t.Errorf("ssrfBlockKind = %q, want private", ssrfBlockKind(err))
		}
		cred := mustCredentialBytes(t, "rtk")
		if _, _, _, err := a.Vend(ctx, prov, r, cred, []string{"repo:read"}); err == nil {
			t.Fatal("Vend to 127.0.0.1 without the option: want error, got nil")
		}
		_ = a.Revoke(ctx, prov, cred)
		if len(fu.tokenRequests) != 0 || len(fu.revokeRequests) != 0 {
			t.Fatalf("upstream was called: token=%d revoke=%d", len(fu.tokenRequests), len(fu.revokeRequests))
		}
	})

	t.Run("allowed with WithAllowPrivateAddresses", func(t *testing.T) {
		fu := newFakeUpstream(t, jsonTokenResponder(map[string]any{
			"access_token": "atk-private", "refresh_token": "rtk", "expires_in": 3600,
		}))
		a := New(fu.server.Client(), &stubSecretResolver{secret: "s"}, WithAllowPrivateAddresses())
		prov := mustProvider(t, fu.configBytes(t, nil, "standard"))
		pending := &resource.ConnectPendingState{ID: "st", UserID: "u", ProviderID: prov.ID, ResourceID: r.ID, CodeVerifier: "v"}
		credBytes, _, err := a.HandleCallback(ctx, prov, r, "code", "", pending)
		if err != nil {
			t.Fatalf("HandleCallback: %v", err)
		}
		access, _, _, err := a.Vend(ctx, prov, r, credBytes, []string{"repo:read"})
		if err != nil {
			t.Fatalf("Vend: %v", err)
		}
		if access != "atk-private" {
			t.Errorf("access = %q, want atk-private", access)
		}
		if err := a.Revoke(ctx, prov, credBytes); err != nil {
			t.Fatalf("Revoke: %v", err)
		}
		if len(fu.tokenRequests) != 2 || len(fu.revokeRequests) != 1 {
			t.Fatalf("upstream calls: token=%d (want 2) revoke=%d (want 1)", len(fu.tokenRequests), len(fu.revokeRequests))
		}
	})
}

func mustCredentialBytes(t *testing.T, refresh string) []byte {
	t.Helper()
	b, err := marshalCredential(refresh)
	if err != nil {
		t.Fatalf("marshal credential: %v", err)
	}
	return b
}
