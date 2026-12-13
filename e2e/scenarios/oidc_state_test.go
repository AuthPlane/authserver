//go:build e2e

package scenarios

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/authplane/authserver/api/shared"
	"github.com/authplane/authserver/e2e"
)

// Sealed-state e2e acceptance tests (A5 to A8, A10).
//
// Accessors these tests assume on e2e.MockOIDCProvider (e2e/mock_oidc.go, R7):
//
//	AuthorizeStates() []string        the `state` query value of every /authorize call, in order
//	TokenVerifiers() []string         the `code_verifier` of every /token call, in order ("" when absent)
//	TokenRequests() int               (exists) token-endpoint calls whose client authentication passed
//	e2e.OIDCTamper.WrongChallenge     bool: the next /authorize stores a code_challenge that no
//	                                  verifier can match, simulating a broken verifier round trip
//
// The mock also exposes Issuer, ClientID and ClientSecret (they exist).

// harnessSessionSecret mirrors e2e/harness.go's fixed session secret; the
// harness derives the state key from it as DeriveKey(secret, "oidc-state").
const harnessSessionSecretForLegacy = "e2e-test-session-secret-32-byte!"

// stateCookieName finds the OIDC state cookie in c's jar (its name depends on
// the Secure policy: R5).
func stateCookie(t *testing.T, h *e2e.TestHarness, c *http.Client) *http.Cookie {
	t.Helper()
	u, err := url.Parse(h.Issuer)
	if err != nil {
		t.Fatalf("issuer URL: %v", err)
	}
	for _, ck := range c.Jar.Cookies(u) {
		if strings.HasSuffix(ck.Name, "authserver_oidc_state") {
			return ck
		}
	}
	t.Fatalf("no OIDC state cookie in the jar after /oidc/start: %v", c.Jar.Cookies(u))
	return nil
}

// startAndAuthorize runs /oidc/start and the IdP's /authorize on c and returns
// the authorize URL AuthPlane sent the browser to and the callback URL the IdP
// bounced back to (not yet fetched).
func (f *oidcFixture) startAndAuthorize(t *testing.T, c *http.Client, redirect string) (authorizeURL, callbackURL string) {
	t.Helper()
	start, err := c.Get(f.h.Issuer + "/oidc/start?redirect=" + url.QueryEscape(redirect))
	if err != nil {
		t.Fatalf("GET /oidc/start: %v", err)
	}
	start.Body.Close()
	if start.StatusCode != http.StatusFound && start.StatusCode != http.StatusSeeOther {
		t.Fatalf("/oidc/start: status %d", start.StatusCode)
	}
	authorizeURL = start.Header.Get("Location")
	idp, err := c.Get(authorizeURL)
	if err != nil {
		t.Fatalf("GET IdP authorize: %v", err)
	}
	idp.Body.Close()
	callbackURL = idp.Header.Get("Location")
	if callbackURL == "" {
		t.Fatalf("IdP authorize: no redirect (status %d); the mock refused AuthPlane's authorize request", idp.StatusCode)
	}
	return authorizeURL, callbackURL
}

// rawCallback fetches u with a hand-built Cookie header (and nothing else), the
// way an attacker holding only the URL would.
func rawCallback(t *testing.T, u string, cookieHeaders ...string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	for _, ch := range cookieHeaders {
		req.Header.Add("Cookie", ch)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET callback: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func queryOf(t *testing.T, raw string) url.Values {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u.Query()
}

// ---------------------------------------------------------------------------
// A5
// ---------------------------------------------------------------------------

func TestOIDCState_A5_SignInSucceedsAndStateHidesVerifierAndCookie(t *testing.T) {
	t.Parallel()
	f := newOIDCFixture(t)
	f.op.SetNextIdentity(e2e.OIDCIdentity{Subject: "okta-a5", Email: "a5@corp.example", Name: "A Five"})
	c := f.h.NewClient()

	authorizeURL, cb := f.startAndAuthorize(t, c, "/")
	cookie := stateCookie(t, f.h, c)
	st, loc := f.callback(t, c, cb)
	if st != http.StatusSeeOther {
		t.Fatalf("callback: status %d (Location %q), want 303: a sign-in against the PKCE-enforcing mock must succeed", st, loc)
	}
	if _, ok := f.sessionUser(t, c); !ok {
		t.Fatal("no session after the sign-in")
	}

	states := f.op.AuthorizeStates()
	verifiers := f.op.TokenVerifiers()
	if len(states) != 1 || len(verifiers) != 1 {
		t.Fatalf("mock recorded %d authorize states and %d token verifiers, want 1 and 1", len(states), len(verifiers))
	}
	state, verifier := states[0], verifiers[0]
	if len(verifier) != 43 {
		t.Errorf("code_verifier received by the mock has %d characters, want 43", len(verifier))
	}
	raw, err := base64.RawURLEncoding.DecodeString(state)
	if err != nil || len(raw) == 0 {
		t.Fatalf("recorded state %q is not unpadded base64url: %v", state, err)
	}
	if raw[0] != 0x02 {
		t.Errorf("decoded state starts with %#x, want the 0x02 version byte", raw[0])
	}
	for _, secret := range []struct{ name, val string }{
		{"code_verifier", verifier}, {"state cookie value", cookie.Value},
	} {
		if secret.val == "" {
			t.Fatalf("%s is empty: the test has nothing to look for", secret.name)
		}
		if strings.Contains(state, secret.val) || bytes.Contains(raw, []byte(secret.val)) {
			t.Errorf("recorded state contains the %s", secret.name)
		}
		// No URL of the sign-in shows either value, even encoded: the authorize
		// URL AuthPlane built and the callback URL the IdP bounced back to.
		for _, u := range []string{authorizeURL, cb} {
			if strings.Contains(u, secret.val) {
				t.Errorf("a sign-in URL carries the %s: %s", secret.name, u)
			}
		}
	}
	q := queryOf(t, authorizeURL)
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		t.Errorf("authorize URL lacks an S256 code_challenge: %s", authorizeURL)
	}
	if q.Get("state") != state {
		t.Error("the state the mock recorded differs from the one in AuthPlane's authorize URL")
	}
	if got := queryOf(t, cb).Get("state"); got != state {
		t.Error("the IdP did not echo the state back unchanged")
	}
}

// ---------------------------------------------------------------------------
// A6
// ---------------------------------------------------------------------------

func TestOIDCState_A6_ReplayedCallbackWithCookieBuiltFromUrlsIsRefused(t *testing.T) {
	t.Parallel()
	f := newOIDCFixture(t)
	f.op.SetNextIdentity(e2e.OIDCIdentity{Subject: "okta-a6", Email: "a6@corp.example"})
	victim := f.h.NewClient()
	_, cb := f.startAndAuthorize(t, victim, "/")
	victimCookie := stateCookie(t, f.h, victim)
	q := queryOf(t, cb)
	state, code := q.Get("state"), q.Get("code")
	if state == "" || code == "" {
		t.Fatalf("callback URL lacks state or code: %s", cb)
	}
	raw, err := base64.RawURLEncoding.DecodeString(state)
	if err != nil {
		t.Fatalf("state is not base64url: %v", err)
	}
	name := victimCookie.Name

	// Everything the URLs show, as cookie values. Byte strings that are not
	// cookie-safe are percent-encoded (and also sent hex-encoded).
	cand := map[string]string{
		"raw state":             state,
		"decoded bytes (pct)":   url.QueryEscape(string(raw)),
		"decoded bytes (hex)":   hex.EncodeToString(raw),
		"code":                  code,
		"empty":                 "",
		"state without padding": strings.TrimRight(state, "="),
	}
	for i := 0; i+32 <= len(raw); i++ {
		cand["32-byte window "+strconv.Itoa(i)] = url.QueryEscape(string(raw[i : i+32]))
	}
	hx := hex.EncodeToString(raw)
	for i := 0; i+32 <= len(hx); i++ {
		cand["32-hex window "+strconv.Itoa(i)] = hx[i : i+32]
	}
	if len(cand) < 100 {
		t.Fatalf("only %d candidate cookie values built; the window sweep did not run", len(cand))
	}
	if cand["32-hex window 0"] == victimCookie.Value {
		t.Fatal("test precondition broken: a URL-derived window equals the real cookie")
	}

	before := f.op.TokenRequests()
	for what, val := range cand {
		st, body := rawCallback(t, cb, name+"="+val)
		if st != http.StatusBadRequest || !strings.Contains(body, "Invalid or expired state") {
			t.Fatalf("cookie from %s: status %d body %.120q, want 400 \"Invalid or expired state\"", what, st, body)
		}
	}
	// Two cookies of the name, one of them the real one (R5).
	for what, hdrs := range map[string][]string{
		"real first, one header":  {name + "=" + victimCookie.Value + "; " + name + "=" + code},
		"real second, one header": {name + "=" + code + "; " + name + "=" + victimCookie.Value},
		"two header lines":        {name + "=" + victimCookie.Value, name + "=" + victimCookie.Value},
	} {
		st, body := rawCallback(t, cb, hdrs...)
		if st != http.StatusBadRequest || !strings.Contains(body, "Invalid or expired state") {
			t.Fatalf("two cookies (%s): status %d body %.120q, want 400", what, st, body)
		}
	}
	if after := f.op.TokenRequests(); after != before {
		t.Fatalf("mock token requests went from %d to %d during the attack, want unchanged", before, after)
	}

	// Control: the legitimate browser can still finish, so the refusals above
	// were about the cookie, not a broken URL or a burned code.
	st, loc := f.callback(t, victim, cb)
	if st != http.StatusSeeOther {
		t.Fatalf("control: victim callback status %d (Location %q), want 303", st, loc)
	}
	if f.op.TokenRequests() != before+1 {
		t.Errorf("control: token requests = %d, want %d", f.op.TokenRequests(), before+1)
	}
}

// ---------------------------------------------------------------------------
// A7
// ---------------------------------------------------------------------------

// legacyEncode is the pre-sealing codec: base64url(payload5 "|" sig) with an
// HMAC-SHA256 signature, keyed with the harness's state key so only the format
// differs from a real in-flight state.
func legacyEncode(key []byte, redirect, nonce, verifier, browser string, issuedAt time.Time) string {
	payload5 := redirect + "|" + nonce + "|" + verifier + "|" + browser + "|" + strconv.FormatInt(issuedAt.UTC().Unix(), 10)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(payload5))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return base64.RawURLEncoding.EncodeToString([]byte(payload5 + "|" + sig))
}

func harnessStateKey() []byte {
	return shared.DeriveKey([]byte(harnessSessionSecretForLegacy), "oidc-state")
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// pkcePair returns a 43-character verifier and its S256 challenge.
func pkcePair() (verifier, challenge string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	verifier = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func (f *oidcFixture) authorizeValues(state, nonce, challenge string) url.Values {
	return url.Values{
		"response_type":         {"code"},
		"client_id":             {f.op.ClientID},
		"redirect_uri":          {f.h.Issuer + "/oidc/callback"},
		"scope":                 {"openid email profile"},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
}

func TestOIDCState_A7_StateFromPreviousCodecIsRefusedThenRetrySucceeds(t *testing.T) {
	t.Parallel()
	f := newOIDCFixture(t)
	f.op.SetNextIdentity(e2e.OIDCIdentity{Subject: "okta-a7", Email: "a7@corp.example"})
	c := f.h.NewClient()

	// Learn the cookie name (R5) from a real start, then replace the cookie
	// with the one a pre-upgrade sign-in would hold.
	start, err := c.Get(f.h.Issuer + "/oidc/start")
	if err != nil {
		t.Fatalf("GET /oidc/start: %v", err)
	}
	start.Body.Close()
	real := stateCookie(t, f.h, c)
	issuer, _ := url.Parse(f.h.Issuer)

	verifier, challenge := pkcePair()
	browser, nonce := randHex(16), randHex(16)
	legacy := legacyEncode(harnessStateKey(), "/", nonce, verifier, browser, time.Now())
	c.Jar.SetCookies(issuer, []*http.Cookie{{Name: real.Name, Value: browser, Path: real.Path}})

	authz, err := c.Get(f.op.Issuer + "/authorize?" + f.authorizeValues(legacy, nonce, challenge).Encode())
	if err != nil {
		t.Fatalf("GET IdP authorize: %v", err)
	}
	authz.Body.Close()
	cb := authz.Header.Get("Location")
	if cb == "" {
		t.Fatalf("mock refused the legacy authorize request (status %d); the legacy state must be a valid VSCHAR string", authz.StatusCode)
	}
	before := f.op.TokenRequests()
	st, loc := f.callback(t, c, cb)
	if st != http.StatusBadRequest {
		t.Fatalf("callback with a legacy state: status %d (Location %q), want 400", st, loc)
	}
	if f.op.TokenRequests() != before {
		t.Errorf("a token request was sent for a legacy state")
	}
	if _, ok := f.sessionUser(t, c); ok {
		t.Error("a session exists after the refused legacy callback")
	}

	// The user starts again and succeeds.
	st, loc = f.federatedLogin(t, c, "/")
	if st != http.StatusSeeOther {
		t.Fatalf("retry: callback status %d (Location %q), want 303", st, loc)
	}
	if _, ok := f.sessionUser(t, c); !ok {
		t.Error("no session after the retry")
	}
}

// ---------------------------------------------------------------------------
// A8: the mock enforces RFC 7636 / RFC 6749
// ---------------------------------------------------------------------------

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (f *oidcFixture) mockAuthorize(t *testing.T, v url.Values) (int, string) {
	t.Helper()
	resp, err := noRedirect.Get(f.op.Issuer + "/authorize?" + v.Encode())
	if err != nil {
		t.Fatalf("GET /authorize: %v", err)
	}
	resp.Body.Close()
	code := ""
	if loc := resp.Header.Get("Location"); loc != "" {
		code = queryOf(t, loc).Get("code")
	}
	return resp.StatusCode, code
}

func (f *oidcFixture) mockToken(t *testing.T, form url.Values) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, f.op.Issuer+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(f.op.ClientID, f.op.ClientSecret)
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatalf("POST /token: %v", err)
	}
	defer resp.Body.Close()
	var body struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body.Error
}

func TestOIDCState_A8_MockTokenEndpointEnforcesPKCE(t *testing.T) {
	t.Parallel()
	f := newOIDCFixture(t)
	f.op.SetNextIdentity(e2e.OIDCIdentity{Subject: "okta-a8", Email: "a8@corp.example"})
	redirectURI := f.h.Issuer + "/oidc/callback"

	freshCode := func(t *testing.T) (code, verifier string) {
		t.Helper()
		verifier, challenge := pkcePair()
		st, code := f.mockAuthorize(t, f.authorizeValues("s"+randHex(8), randHex(8), challenge))
		if st != http.StatusFound || code == "" {
			t.Fatalf("authorize with valid parameters: status %d code %q, want a 302 with a code", st, code)
		}
		return code, verifier
	}
	form := func(code, verifier string, mod func(url.Values)) url.Values {
		v := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}}
		if verifier != "" {
			v.Set("code_verifier", verifier)
		}
		if mod != nil {
			mod(v)
		}
		return v
	}

	t.Run("control: the right verifier is accepted", func(t *testing.T) {
		code, ver := freshCode(t)
		if st, e := f.mockToken(t, form(code, ver, nil)); st != http.StatusOK {
			t.Fatalf("status %d error %q, want 200", st, e)
		}
	})
	_, other := pkcePair()
	for name, mod := range map[string]func(code, ver string) url.Values{
		"wrong verifier":        func(c, _ string) url.Values { return form(c, other, nil) },
		"missing verifier":      func(c, _ string) url.Values { return form(c, "", nil) },
		"empty verifier":        func(c, _ string) url.Values { return form(c, "", func(v url.Values) { v.Set("code_verifier", "") }) },
		"verifier is challenge": func(c, v string) url.Values { return form(c, sha256B64(v), nil) },
		"verifier truncated":    func(c, v string) url.Values { return form(c, v[:len(v)-1], nil) },
		"verifier with suffix":  func(c, v string) url.Values { return form(c, v+"A", nil) },
	} {
		t.Run(name, func(t *testing.T) {
			code, ver := freshCode(t)
			st, e := f.mockToken(t, mod(code, ver))
			if st != http.StatusBadRequest || e != "invalid_grant" {
				t.Errorf("status %d error %q, want 400 invalid_grant", st, e)
			}
		})
	}
	t.Run("other token-request defects are 400", func(t *testing.T) {
		for name, mod := range map[string]func(v url.Values){
			"redirect_uri mismatch": func(v url.Values) { v.Set("redirect_uri", redirectURI+"x") },
			"redirect_uri missing":  func(v url.Values) { v.Del("redirect_uri") },
			"grant_type missing":    func(v url.Values) { v.Del("grant_type") },
			"grant_type wrong":      func(v url.Values) { v.Set("grant_type", "client_credentials") },
		} {
			code, ver := freshCode(t)
			if st, _ := f.mockToken(t, form(code, ver, mod)); st != http.StatusBadRequest {
				t.Errorf("%s: status %d, want 400", name, st)
			}
		}
	})
	t.Run("a code cannot be redeemed twice", func(t *testing.T) {
		code, ver := freshCode(t)
		f.mockToken(t, form(code, ver, nil))
		if st, e := f.mockToken(t, form(code, ver, nil)); st != http.StatusBadRequest || e != "invalid_grant" {
			t.Errorf("replay: status %d error %q, want 400 invalid_grant", st, e)
		}
	})
}

func sha256B64(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestOIDCState_A8_MockAuthorizeEndpointEnforcesPKCEAndState(t *testing.T) {
	t.Parallel()
	f := newOIDCFixture(t)
	_, challenge := pkcePair()
	good := func() url.Values { return f.authorizeValues("state-"+randHex(4), randHex(8), challenge) }

	if st, code := f.mockAuthorize(t, good()); st != http.StatusFound || code == "" {
		t.Fatalf("control: valid authorize status %d code %q, want 302 with a code", st, code)
	}
	cases := map[string]func(v url.Values){
		"state with a space":         func(v url.Values) { v.Set("state", "a b") },
		"state with a leading space": func(v url.Values) { v.Set("state", " abc") },
		"state with DEL":             func(v url.Values) { v.Set("state", "ab\x7fc") },
		"state with a newline":       func(v url.Values) { v.Set("state", "ab\nc") },
		"state with a tab":           func(v url.Values) { v.Set("state", "ab\tc") },
		"state with non-ASCII":       func(v url.Values) { v.Set("state", "abéc") },
		"state empty":                func(v url.Values) { v.Set("state", "") },
		"state missing":              func(v url.Values) { v.Del("state") },
		"code_challenge missing":     func(v url.Values) { v.Del("code_challenge") },
		"code_challenge empty":       func(v url.Values) { v.Set("code_challenge", "") },
		"method missing":             func(v url.Values) { v.Del("code_challenge_method") },
		"method plain":               func(v url.Values) { v.Set("code_challenge_method", "plain") },
		"method lower-case s256":     func(v url.Values) { v.Set("code_challenge_method", "s256") },
		"response_type token":        func(v url.Values) { v.Set("response_type", "token") },
		"response_type missing":      func(v url.Values) { v.Del("response_type") },
		"client_id missing":          func(v url.Values) { v.Del("client_id") },
		"redirect_uri missing":       func(v url.Values) { v.Del("redirect_uri") },
		"scope missing":              func(v url.Values) { v.Del("scope") },
		"scope without openid":       func(v url.Values) { v.Set("scope", "email profile") },
		"nonce missing":              func(v url.Values) { v.Del("nonce") },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			v := good()
			mod(v)
			if st, code := f.mockAuthorize(t, v); st != http.StatusBadRequest || code != "" {
				t.Errorf("status %d code %q, want 400 and no code", st, code)
			}
		})
	}
}

// A8, AuthPlane half: a verifier that does not match the stored challenge makes
// the mock answer invalid_grant, and the callback answers 401 with no session.
func TestOIDCState_A8_BrokenVerifierRoundTripIs401WithNoSession(t *testing.T) {
	t.Parallel()
	f := newOIDCFixture(t)
	f.op.SetNextIdentity(e2e.OIDCIdentity{Subject: "okta-a8b", Email: "a8b@corp.example"})
	f.op.SetNextTamper(e2e.OIDCTamper{WrongChallenge: true})
	c := f.h.NewClient()

	st, loc := f.federatedLogin(t, c, "/")
	if st != http.StatusUnauthorized {
		t.Fatalf("callback status %d (Location %q), want 401 when the IdP rejects the verifier", st, loc)
	}
	if v := f.op.TokenVerifiers(); len(v) != 1 || len(v[0]) != 43 {
		t.Errorf("token requests carried verifiers %q, want exactly one 43-character verifier", v)
	}
	if _, ok := f.sessionUser(t, c); ok {
		t.Error("a session exists after the IdP refused the verifier")
	}
	for _, u := range f.users(t) {
		if u.Email == "a8b@corp.example" {
			t.Errorf("user %+v was provisioned after a failed PKCE exchange", u)
		}
	}
}

// ---------------------------------------------------------------------------
// A10
// ---------------------------------------------------------------------------

func TestOIDCState_A10_VictimsCodeWithAttackersOwnStateIsRefused(t *testing.T) {
	t.Parallel()
	f := newOIDCFixture(t)

	victim := f.h.NewClient()
	f.op.SetNextIdentity(e2e.OIDCIdentity{Subject: "okta-victim", Email: "victim@corp.example", Name: "Victim"})
	_, victimCB := f.startAndAuthorize(t, victim, "/")
	victimCode := queryOf(t, victimCB).Get("code")

	attacker := f.h.NewClient()
	f.op.SetNextIdentity(e2e.OIDCIdentity{Subject: "okta-attacker", Email: "attacker@corp.example", Name: "Attacker"})
	_, attackerCB := f.startAndAuthorize(t, attacker, "/")
	q := queryOf(t, attackerCB)
	if q.Get("code") == victimCode || victimCode == "" {
		t.Fatalf("test precondition: codes %q and %q must be distinct and non-empty", q.Get("code"), victimCode)
	}
	q.Set("code", victimCode) // attacker's own state and cookie, victim's code
	u, _ := url.Parse(attackerCB)
	u.RawQuery = q.Encode()

	st, loc := f.callback(t, attacker, u.String())
	if st != http.StatusUnauthorized {
		t.Fatalf("callback with the victim's code: status %d (Location %q), want 401", st, loc)
	}
	for who, c := range map[string]*http.Client{"attacker": attacker, "victim": victim} {
		if sub, ok := f.sessionUser(t, c); ok {
			t.Errorf("%s holds a session (sub %q) after the injected-code callback", who, sub)
		}
	}
	for _, u := range f.users(t) {
		if u.Email == "victim@corp.example" || u.Email == "attacker@corp.example" {
			t.Errorf("user %+v was provisioned by the injected-code callback", u)
		}
	}
}
