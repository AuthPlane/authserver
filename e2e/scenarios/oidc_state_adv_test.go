//go:build e2e

package scenarios

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/authplane/authserver/e2e"
)

// Adversarial probes of the mock IdP's PKCE enforcement (R7) and of replay
// through the real stack (T5).

// A8 (R7): method spellings a lenient IdP would accept are refused.
func TestOIDCState_A8_Adv_MockRefusesChallengeMethodVariants(t *testing.T) {
	t.Parallel()
	f := newOIDCFixture(t)
	_, challenge := pkcePair()
	for name, mod := range map[string]func(v url.Values){
		"method lowercase":     func(v url.Values) { v.Set("code_challenge_method", "s256") },
		"method trailing sp":   func(v url.Values) { v.Set("code_challenge_method", "S256 ") },
		"method plain":         func(v url.Values) { v.Set("code_challenge_method", "plain") },
		"method missing":       func(v url.Values) { v.Del("code_challenge_method") },
		"method empty":         func(v url.Values) { v.Set("code_challenge_method", "") },
		"challenge missing":    func(v url.Values) { v.Del("code_challenge") },
		"state with tab":       func(v url.Values) { v.Set("state", "a\tb") },
		"state non-ascii":      func(v url.Values) { v.Set("state", "abé") },
		"state empty":          func(v url.Values) { v.Set("state", "") },
		"scope openid-ish":     func(v url.Values) { v.Set("scope", "openidx email") },
		"response_type token":  func(v url.Values) { v.Set("response_type", "code token") },
		"nonce missing":        func(v url.Values) { v.Del("nonce") },
		"redirect_uri missing": func(v url.Values) { v.Del("redirect_uri") },
	} {
		t.Run(name, func(t *testing.T) {
			v := f.authorizeValues("s"+randHex(8), randHex(8), challenge)
			mod(v)
			if st, code := f.mockAuthorize(t, v); st != http.StatusBadRequest || code != "" {
				t.Errorf("status %d code %q, want 400 and no code", st, code)
			}
		})
	}
}

// A8/A10 (R7): a verifier that is valid for ANOTHER code is refused, and a
// code is burned by a failed redemption (no retry with the right verifier).
func TestOIDCState_A8_Adv_MockBindsVerifierToItsCodeAndBurnsOnFailure(t *testing.T) {
	t.Parallel()
	f := newOIDCFixture(t)
	f.op.SetNextIdentity(e2e.OIDCIdentity{Subject: "okta-adv", Email: "adv@corp.example"})
	redirectURI := f.h.Issuer + "/oidc/callback"
	form := func(code, ver string) url.Values {
		return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "code_verifier": {ver}}
	}
	v1, c1 := pkcePair()
	v2, c2 := pkcePair()
	_, code1 := f.mockAuthorize(t, f.authorizeValues("s"+randHex(8), randHex(8), c1))
	_, code2 := f.mockAuthorize(t, f.authorizeValues("s"+randHex(8), randHex(8), c2))
	if code1 == "" || code2 == "" {
		t.Fatal("authorize did not issue codes")
	}
	if st, e := f.mockToken(t, form(code1, v2)); st != http.StatusBadRequest || e != "invalid_grant" {
		t.Errorf("code1 with code2's verifier: status %d error %q, want 400 invalid_grant", st, e)
	}
	if st, e := f.mockToken(t, form(code1, v1)); st != http.StatusBadRequest || e != "invalid_grant" {
		t.Errorf("code1 retried with its own verifier after a failure: status %d error %q, want 400 invalid_grant (code burned)", st, e)
	}
	// verifier sent in the query string instead of the form body is not a verifier.
	req, _ := http.NewRequest(http.MethodPost, f.op.Issuer+"/token?code_verifier="+url.QueryEscape(v2),
		strings.NewReader(url.Values{"grant_type": {"authorization_code"}, "code": {code2}, "redirect_uri": {redirectURI}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(f.op.ClientID, f.op.ClientSecret)
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatalf("POST /token: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("verifier in query string: status %d, want 400", resp.StatusCode)
	}
}

// T5 (A6): after the victim's sign-in completes, replaying the same callback
// URL from the victim's own browser (cookie burned) and from a fresh client
// with a cookie of the browser nonce's former value is refused with no token
// request.
func TestOIDCState_A6_Adv_ReplayAfterCompletionIsRefused(t *testing.T) {
	t.Parallel()
	f := newOIDCFixture(t)
	f.op.SetNextIdentity(e2e.OIDCIdentity{Subject: "okta-replay", Email: "replay@corp.example"})
	c := f.h.NewClient()
	_, cb := f.startAndAuthorize(t, c, "/")
	ck := stateCookie(t, f.h, c)
	name := ck.Name
	st, loc := f.callback(t, c, cb)
	if st != http.StatusSeeOther {
		t.Fatalf("victim callback: status %d (Location %q), want 303", st, loc)
	}
	before := f.op.TokenRequests()

	if st, _ := f.callback(t, c, cb); st != http.StatusBadRequest {
		t.Errorf("same browser replay: status %d, want 400", st)
	}
	// A URL-only attacker sets the cookie to the state from the URL.
	if st, body := rawCallback(t, cb, name+"="+queryOf(t, cb).Get("state")); st != http.StatusBadRequest || !strings.Contains(body, "Invalid or expired state") {
		t.Errorf("URL-only replay: status %d, want 400 Invalid or expired state", st)
	}
	if got := f.op.TokenRequests(); got != before {
		t.Errorf("token requests went from %d to %d on replays without the cookie value", before, got)
	}
}
