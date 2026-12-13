package serviceaccount

import (
	"context"
	"testing"

	"github.com/authplane/authserver/internal/domain/resource"
)

// connect.allow_private_addresses: the pre-flight lets a token endpoint on a
// private network through, but never link-local (cloud metadata).
func TestCheckExternalURL_AllowPrivateAddresses(t *testing.T) {
	for _, u := range []string{"http://127.0.0.1/token", "https://10.1.2.3/token", "https://192.168.0.9/token", "https://[fd00::1]/token"} {
		if err := checkExternalURL(u, false, false); err == nil {
			t.Errorf("%s: refused by default: got nil error", u)
		}
		if err := checkExternalURL(u, false, true); err != nil {
			t.Errorf("%s: with allow_private_addresses: unexpected error %v", u, err)
		}
	}
	for _, u := range []string{"http://169.254.169.254/", "http://[fe80::1]/", "http://100.100.100.200/", "http://0.0.0.0/"} {
		if err := checkExternalURL(u, true, true); err == nil {
			t.Errorf("%s: want refusal under every option, got nil", u)
		}
	}
}

func TestServiceAccountAdapter_PrivateTokenURL_OnlyWithOption(t *testing.T) {
	_, keyPEM := rsaKeyPair(t)
	r := mustResource(resource.Scope{Name: "calendar:read", Upstream: "cal.read"})
	cred, _ := marshalCredential("alice@example.com")

	fu := newFakeUpstream(t, jsonTokenResponder(map[string]any{"access_token": "atk-sa", "expires_in": 600}))
	prov := mustProvider(t, fu.configBytes(t, "RS256", 0))

	off := New(fu.server.Client(), &stubSecretResolver{pem: keyPEM})
	if _, _, _, err := off.Vend(context.Background(), prov, r, cred, []string{"calendar:read"}); err == nil {
		t.Fatal("Vend to 127.0.0.1 without the option: want error, got nil")
	}
	if len(fu.tokenRequests) != 0 {
		t.Fatalf("upstream called %d times without the option", len(fu.tokenRequests))
	}

	on := New(fu.server.Client(), &stubSecretResolver{pem: keyPEM}, WithAllowPrivateAddresses())
	access, _, _, err := on.Vend(context.Background(), prov, r, cred, []string{"calendar:read"})
	if err != nil {
		t.Fatalf("Vend with the option: %v", err)
	}
	if access != "atk-sa" {
		t.Errorf("access = %q, want atk-sa", access)
	}
}
