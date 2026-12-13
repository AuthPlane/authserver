//go:build e2e

package scenarios

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// Round-2 adversarial probes of the mock IdP's RFC 7636 syntax and RFC 6749
// §3.1 repeated-parameter checks (R7, A8).

func TestOIDCState_A8_Adv2_MockSyntaxEdges(t *testing.T) {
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

	// Verifiers whose S256 hash is what /authorize stored, but whose syntax
	// is outside RFC 7636 §4.1: a regexp anchored with a multiline-style $
	// or a lenient charset would let them through.
	for name, ver := range map[string]string{
		"43 chars + trailing newline": strings.Repeat("a", 43) + "\n",
		"newline inside":              strings.Repeat("a", 21) + "\n" + strings.Repeat("a", 21),
		"plus sign":                   strings.Repeat("a", 42) + "+",
		"slash":                       strings.Repeat("a", 42) + "/",
		"equals padding":              strings.Repeat("a", 42) + "=",
		"space":                       strings.Repeat("a", 42) + " ",
		"non-ascii":                   strings.Repeat("a", 42) + "é",
	} {
		t.Run("verifier "+name, func(t *testing.T) {
			code := codeFor(t, sha256B64(ver))
			if st, e := f.mockToken(t, token(code, ver)); st != http.StatusBadRequest || e != "invalid_grant" {
				t.Errorf("status %d error %q, want 400 invalid_grant", st, e)
			}
		})
	}
	for name, ver := range map[string]string{
		"43 chars":          strings.Repeat("a", 43),
		"unreserved marks":  strings.Repeat("a", 39) + "-._~",
		"pkcePair verifier": func() string { v, _ := pkcePair(); return v }(),
	} {
		t.Run("control verifier "+name, func(t *testing.T) {
			if st, e := f.mockToken(t, token(codeFor(t, sha256B64(ver)), ver)); st != http.StatusOK {
				t.Errorf("status %d error %q, want 200", st, e)
			}
		})
	}

	_, challenge := pkcePair()
	for name, mod := range map[string]func(v url.Values){
		"challenge + newline":       func(v url.Values) { v.Set("code_challenge", challenge+"\n") },
		"challenge 42 chars":        func(v url.Values) { v.Set("code_challenge", challenge[:42]) },
		"challenge 44 chars":        func(v url.Values) { v.Set("code_challenge", challenge+"A") },
		"challenge std base64 '+'":  func(v url.Values) { v.Set("code_challenge", challenge[:42]+"+") },
		"method S256 then plain":    func(v url.Values) { v.Add("code_challenge_method", "plain") },
		"nonce twice, second empty": func(v url.Values) { v.Add("nonce", "") },
		"client_id twice":           func(v url.Values) { v.Add("client_id", v.Get("client_id")) },
		"redirect_uri twice":        func(v url.Values) { v.Add("redirect_uri", "https://evil.example/cb") },
		"response_type twice":       func(v url.Values) { v.Add("response_type", "code") },
		"scope twice":               func(v url.Values) { v.Add("scope", "openid") },
	} {
		t.Run("authorize "+name, func(t *testing.T) {
			v := f.authorizeValues("s"+randHex(8), randHex(8), challenge)
			mod(v)
			if st, code := f.mockAuthorize(t, v); st != http.StatusBadRequest || code != "" {
				t.Errorf("status %d code %q, want 400 and no code", st, code)
			}
		})
	}

	for name, mod := range map[string]func(v url.Values){
		"grant_type twice":             func(v url.Values) { v.Add("grant_type", "authorization_code") },
		"code twice":                   func(v url.Values) { v.Add("code", v.Get("code")) },
		"redirect_uri twice":           func(v url.Values) { v.Add("redirect_uri", v.Get("redirect_uri")) },
		"verifier twice, second empty": func(v url.Values) { v.Add("code_verifier", "") },
	} {
		t.Run("token "+name, func(t *testing.T) {
			ver, ch := pkcePair()
			form := token(codeFor(t, ch), ver)
			mod(form)
			if st, _ := f.mockToken(t, form); st != http.StatusBadRequest {
				t.Errorf("status %d, want 400", st)
			}
		})
	}
}
