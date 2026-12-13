package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/authplane/authserver/api/shared"
	"github.com/authplane/authserver/internal/adapters/static"
	"github.com/authplane/authserver/internal/ports/output"
)

// Adversarial probes of the OIDC callback and start (R3, R5, R6).

// flakySessionCfg answers the session policy, but fails the calls whose
// 1-based index is in fail.
type flakySessionCfg struct {
	cfg   output.SessionConfig
	calls atomic.Int32
	fail  map[int32]bool
}

func (f *flakySessionCfg) Config(context.Context) (output.SessionConfig, error) {
	n := f.calls.Add(1)
	if f.fail[n] {
		return output.SessionConfig{}, errors.New("session policy backend blip")
	}
	return f.cfg, nil
}

// O3/A9 (R5): with Secure set by the session policy (and the boot floor off),
// a policy-resolution failure at the callback makes the handler fall back to
// the boot floor and read the UNPREFIXED cookie name, which a sibling host can
// plant. A login-CSRF attacker who plants authserver_oidc_state=<own browser
// nonce> and sends the victim to the callback with the attacker's own code and
// state must still be refused (400, or 500 when the policy does not resolve)
// with no token request.
func TestOIDCCallback_A9_Adv_PolicyOutageDoesNotHonourPlantedUnprefixedCookie(t *testing.T) {
	for name, fail := range map[string]map[int32]bool{
		"one blip at the cookie-name resolution": {1: true},
		"outage for the whole callback":          {1: true, 2: true, 3: true, 4: true, 5: true},
	} {
		t.Run(name, func(t *testing.T) {
			codec := a9Codec()
			o := &countingOIDC{}
			h := newTestHandler(t, codec, o)
			h.session = shared.NewSessionMiddleware(
				static.NewSessionSecretProvider([]byte("test-secret-32-bytes-padding-xxxxx")),
				&flakySessionCfg{cfg: output.SessionConfig{MaxAge: time.Hour, SameSite: http.SameSiteLaxMode, Secure: true}, fail: fail},
				"test_session", false)

			// Attacker's own state (their browser nonce "atk") plus the planted
			// unprefixed cookie; no __Host- cookie in the victim's browser.
			w := a9Callback(h, a9Wire(t, codec, "atk"), func(r *http.Request) {
				r.AddCookie(&http.Cookie{Name: a9PlainCookie, Value: "atk"})
			})
			if w.Code != http.StatusBadRequest && w.Code != http.StatusInternalServerError {
				t.Errorf("status=%d, want 400 or 500", w.Code)
			}
			if n := o.calls.Load(); n != 0 {
				t.Errorf("%d token request(s) sent on a planted unprefixed cookie while Secure is configured", n)
			}
			if len(cookiesNamed(w, "test_session")) != 0 {
				t.Errorf("victim signed in as the attacker via a planted unprefixed cookie")
			}
		})
	}
}

// O2/A3 (R3, handler half): a substituted codec that returns an empty nonce,
// empty browser nonce or a zero issued-at is refused before any token request,
// including when the browser sends an empty cookie (hmac.Equal("", "") is true).
func TestOIDCCallback_A3_Adv_StubCodecEmptyFields_NoTokenRequest(t *testing.T) {
	now := time.Now().UTC()
	cases := map[string]output.State{
		"empty nonce":         {Redirect: "/", Nonce: "", Verifier: "v", BrowserNonce: "b", IssuedAt: now},
		"empty browser nonce": {Redirect: "/", Nonce: "n", Verifier: "v", BrowserNonce: "", IssuedAt: now},
		"zero issued-at":      {Redirect: "/", Nonce: "n", Verifier: "v", BrowserNonce: "b"},
		"all empty":           {},
	}
	for name, st := range cases {
		for _, secure := range []bool{false, true} {
			cn := a9PlainCookie
			if secure {
				cn = a9HostCookie
			}
			for _, cookieVal := range []string{"", "b"} {
				o := &countingOIDC{}
				h := newHandlerWithSecure(t, secure, fixedStateCodec{st: st}, o)
				w := a9Callback(h, "opaque", func(r *http.Request) { r.Header.Set("Cookie", cn+"="+cookieVal) })
				if w.Code != http.StatusBadRequest || o.calls.Load() != 0 || len(cookiesNamed(w, "test_session")) != 0 {
					t.Errorf("%s secure=%v cookie=%q: status=%d token requests=%d, want 400 and 0", name, secure, cookieVal, w.Code, o.calls.Load())
				}
			}
		}
	}
}

// O3/A9 (R5): case and spelling variants of the cookie name are different
// cookies. With Secure on, a planted variant alone is refused; next to a good
// __Host- cookie it is ignored (not counted as a duplicate).
func TestOIDCCallback_A9_Adv_CookieNameVariants(t *testing.T) {
	variants := []string{
		"__HOST-authserver_oidc_state",
		"__host-authserver_oidc_state",
		"__Host-Authserver_oidc_state",
		"__Secure-authserver_oidc_state",
		"__Host-authserver_oidc_state_",
		"__Host-authserver%5Foidc_state",
		"AUTHSERVER_OIDC_STATE",
	}
	for _, v := range variants {
		codec := a9Codec()
		o := &countingOIDC{}
		h := newHandlerWithSecure(t, true, codec, o)
		wire := a9Wire(t, codec, "b")
		w := a9Callback(h, wire, func(r *http.Request) { r.Header.Set("Cookie", v+"=b") })
		assertRefusedNoSignIn(t, w, o, "planted variant "+v)

		o2 := &countingOIDC{}
		h2 := newHandlerWithSecure(t, true, codec, o2)
		w = a9Callback(h2, wire, func(r *http.Request) { r.Header.Set("Cookie", v+"=evil; "+a9HostCookie+"=b") })
		if w.Code != http.StatusSeeOther || o2.calls.Load() != 1 {
			t.Errorf("variant %s next to a good cookie: status=%d token requests=%d, want 303 and 1", v, w.Code, o2.calls.Load())
		}
	}
	// Secure off: the __Host- name is not the name in use and must not bind.
	codec := a9Codec()
	o := &countingOIDC{}
	h := newHandlerWithSecure(t, false, codec, o)
	w := a9Callback(h, a9Wire(t, codec, "b"), func(r *http.Request) { r.Header.Set("Cookie", a9HostCookie+"=b") })
	assertRefusedNoSignIn(t, w, o, "__Host- cookie with Secure off")
}

// O3/A9 (R5): duplicates spelled so a naive parser might see one cookie.
func TestOIDCCallback_A9_Adv_DuplicateSpellings(t *testing.T) {
	for _, secure := range []bool{true, false} {
		n := a9PlainCookie
		if secure {
			n = a9HostCookie
		}
		for vn, hdrs := range map[string][]string{
			"quoted and bare":         {n + `="b"; ` + n + "=b"},
			"no space after ;":        {n + "=b;" + n + "=evil"},
			"trailing ; then dup":     {n + "=b;", n + "=evil;"},
			"dup after unrelated":     {"x=1; " + n + "=b; y=2; " + n + "=evil"},
			"dup with empty header":   {"", n + "=b", n + "=evil"},
			"three lines, one each":   {n + "=evil", "z=1", n + "=b"},
			"good plus invalid value": {n + "=b; " + n + "=\"ev il\""},
		} {
			codec := a9Codec()
			o := &countingOIDC{}
			h := newHandlerWithSecure(t, secure, codec, o)
			w := a9Callback(h, a9Wire(t, codec, "b"), func(r *http.Request) {
				for _, v := range hdrs {
					r.Header.Add("Cookie", v)
				}
			})
			if vn == "good plus invalid value" {
				// Go drops a cookie whose value is not a valid cookie-value; the
				// browser would not send it either. Either outcome is safe as
				// long as no token request goes out on a mismatch.
				if w.Code != http.StatusSeeOther && o.calls.Load() != 0 {
					t.Errorf("secure=%v %s: status=%d token requests=%d", secure, vn, w.Code, o.calls.Load())
				}
				continue
			}
			assertRefusedNoSignIn(t, w, o, n+"/"+vn)
		}
	}
}

// G7/A11 (R6): the cap counts decoded bytes, not query characters or runes.
func TestOIDCStart_A11_Adv_RedirectCapCountsDecodedBytes(t *testing.T) {
	start := func(rawQuery string) *httptest.ResponseRecorder {
		h := newHandlerWithSecure(t, true, a9Codec(), &stubOIDC{})
		req := httptest.NewRequestWithContext(context.Background(), "GET", "/oidc/start?"+rawQuery, nil)
		w := httptest.NewRecorder()
		h.handleOIDCStart(w, req)
		return w
	}
	// 944 bytes spelled as 2832 query characters: allowed, state <= 1500.
	w := start("redirect=" + strings.Repeat("%41", 944))
	if w.Code != http.StatusFound {
		t.Fatalf("944 percent-encoded bytes: status=%d, want 302", w.Code)
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	if s := loc.Query().Get("state"); len(s) > 1500 {
		t.Errorf("state is %d characters, want <= 1500", len(s))
	}
	// 944 bytes of 0xFF (invalid UTF-8, 944 "runes"): allowed and bounded.
	w = start("redirect=" + strings.Repeat("%FF", 944))
	if w.Code != http.StatusFound {
		t.Fatalf("944 0xFF bytes: status=%d, want 302", w.Code)
	}
	loc, _ = url.Parse(w.Header().Get("Location"))
	if s := loc.Query().Get("state"); len(s) > 1500 {
		t.Errorf("0xFF state is %d characters, want <= 1500", len(s))
	}
	// 945 bytes, 315 four-byte runes = 1260 bytes: refused, no cookie.
	for name, q := range map[string]string{
		"945 x 0xFF":               "redirect=" + strings.Repeat("%FF", 945),
		"315 4-byte runes":         "redirect=" + strings.Repeat(url.QueryEscape("\U0001F600"), 315),
		"short first, long second": "redirect=/a&redirect=" + strings.Repeat("a", 2000),
	} {
		w := start(q)
		if name == "short first, long second" {
			// Only the first value is used; it must be what lands in the state.
			if w.Code != http.StatusFound {
				t.Errorf("%s: status=%d, want 302", name, w.Code)
				continue
			}
			loc, _ := url.Parse(w.Header().Get("Location"))
			st, err := a9Codec().Decode(context.Background(), []byte(loc.Query().Get("state")))
			if err != nil || st.Redirect != "/a" {
				t.Errorf("%s: state redirect=%q err=%v, want /a", name, st.Redirect, err)
			}
			continue
		}
		if w.Code != http.StatusBadRequest || len(w.Result().Cookies()) != 0 {
			t.Errorf("%s: status=%d cookies=%v, want 400 and none", name, w.Code, w.Result().Cookies())
		}
	}
}
