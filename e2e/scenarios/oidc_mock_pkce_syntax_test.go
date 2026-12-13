//go:build e2e

package scenarios

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The mock IdP refuses what a real one refuses even when the S256 hashes
// match: a verifier outside RFC 7636 §4.1 syntax, a challenge that is not 43
// base64url characters, and a parameter sent twice (RFC 6749 §3.1).
func TestOIDCState_A8_MockRefusesPKCESyntaxAndRepeatedParams(t *testing.T) {
	t.Parallel()
	f := newOIDCFixture(t)
	redirectURI := f.h.Issuer + "/oidc/callback"

	codeFor := func(t *testing.T, challenge string) string {
		t.Helper()
		st, code := f.mockAuthorize(t, f.authorizeValues("s"+randHex(8), randHex(8), challenge))
		if st != http.StatusFound || code == "" {
			t.Fatalf("authorize: status %d code %q, want 302 with a code", st, code)
		}
		return code
	}
	token := func(code, verifier string) url.Values {
		return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "code_verifier": {verifier}}
	}

	for name, ver := range map[string]string{
		"42 characters":  strings.Repeat("a", 42),
		"129 characters": strings.Repeat("a", 129),
		"bad character":  strings.Repeat("a", 42) + "+",
	} {
		t.Run("verifier "+name, func(t *testing.T) {
			code := codeFor(t, sha256B64(ver)) // the hash matches; the syntax does not
			if st, e := f.mockToken(t, token(code, ver)); st != http.StatusBadRequest || e != "invalid_grant" {
				t.Errorf("status %d error %q, want 400 invalid_grant", st, e)
			}
		})
	}
	t.Run("control: 128-character verifier", func(t *testing.T) {
		ver := strings.Repeat("a", 128)
		if st, e := f.mockToken(t, token(codeFor(t, sha256B64(ver)), ver)); st != http.StatusOK {
			t.Errorf("status %d error %q, want 200", st, e)
		}
	})

	_, challenge := pkcePair()
	for name, mod := range map[string]func(v url.Values){
		"padded challenge": func(v url.Values) { v.Set("code_challenge", challenge+"=") },
		"hex challenge":    func(v url.Values) { v.Set("code_challenge", randHex(32)) },
		"state twice":      func(v url.Values) { v.Add("state", "other") },
		"challenge twice":  func(v url.Values) { v.Add("code_challenge", challenge) },
	} {
		t.Run("authorize "+name, func(t *testing.T) {
			v := f.authorizeValues("s"+randHex(8), randHex(8), challenge)
			mod(v)
			if st, code := f.mockAuthorize(t, v); st != http.StatusBadRequest || code != "" {
				t.Errorf("status %d code %q, want 400 and no code", st, code)
			}
		})
	}
	t.Run("token verifier twice", func(t *testing.T) {
		ver, ch := pkcePair()
		form := token(codeFor(t, ch), ver)
		form.Add("code_verifier", ver)
		if st, _ := f.mockToken(t, form); st != http.StatusBadRequest {
			t.Errorf("status %d, want 400", st)
		}
	})
}
