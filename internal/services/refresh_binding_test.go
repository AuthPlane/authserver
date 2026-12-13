package services

import (
	"testing"

	"github.com/authplane/authserver/internal/domain/client"
)

// RFC 9449 §5 binds refresh tokens of public clients only; a confidential
// client's refresh token is sender-constrained by client authentication.
func TestRefreshBindJKT_PublicClientsOnly(t *testing.T) {
	public := &client.Client{TokenEndpointAuthMethod: "none"}
	confidential := &client.Client{TokenEndpointAuthMethod: "client_secret_basic", SecretHash: "$2a$10$hash"}
	if got := refreshBindJKT(public, "jkt"); got != "jkt" {
		t.Errorf("public client: got %q, want jkt", got)
	}
	if got := refreshBindJKT(confidential, "jkt"); got != "" {
		t.Errorf("confidential client: got %q, want unbound", got)
	}
	if got := refreshBindJKT(public, ""); got != "" {
		t.Errorf("no DPoP: got %q, want unbound", got)
	}
}

func TestRefreshTokenBoundJKT(t *testing.T) {
	for plain, want := range map[string]string{
		"AbC-_123": "",
		"AbC-_123" + refreshJKTSeparator + "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I",
	} {
		if got := refreshTokenBoundJKT(plain); got != want {
			t.Errorf("refreshTokenBoundJKT(%q) = %q, want %q", plain, got, want)
		}
	}
}
