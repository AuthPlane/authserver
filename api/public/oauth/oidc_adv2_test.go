package oauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/authplane/authserver/api/shared"
	"github.com/authplane/authserver/internal/adapters/static"
	"github.com/authplane/authserver/internal/ports/output"
)

// Round-2 adversarial probes of the callback's cookie-policy outage path (R5).

func adv2Handler(t *testing.T, cfg output.SessionConfigProvider, floor bool, mount string, o OIDCFlowProvider) *oidcHandler {
	t.Helper()
	h := newTestHandler(t, a9Codec(), o)
	h.session = shared.NewSessionMiddleware(
		static.NewSessionSecretProvider([]byte("test-secret-32-bytes-padding-xxxxx")),
		cfg, "test_session", floor)
	if mount != "" {
		h.urls = mountURLs(mount)
	}
	return h
}

// adv2Start runs /oidc/start with a healthy policy and returns the state on
// the authorize URL and the state cookie it set.
func adv2Start(t *testing.T, h *oidcHandler) (string, *http.Cookie) {
	t.Helper()
	w := httptest.NewRecorder()
	h.handleOIDCStart(w, httptest.NewRequestWithContext(context.Background(), "GET", "/oidc/start?redirect=/x", nil))
	if w.Code != http.StatusFound {
		t.Fatalf("start: status %d", w.Code)
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatalf("start location: %v", err)
	}
	cs := w.Result().Cookies()
	if len(cs) != 1 {
		t.Fatalf("start set %d cookies, want 1", len(cs))
	}
	return loc.Query().Get("state"), cs[0]
}

func adv2Burned(w *httptest.ResponseRecorder, name, path string, secure bool) bool {
	for _, c := range cookiesNamed(w, name) {
		if c.MaxAge < 0 && c.Value == "" && c.Path == path && c.Secure == secure && c.Domain == "" {
			return true
		}
	}
	return false
}

// O3/A9 (R5): a policy outage at the callback answers 500 with no token
// request, even for a legitimate sign-in in flight, and burns the state
// cookie under both names, each with the path it was set with.
func TestOIDCCallback_A9_Adv2_PolicyOutageBurnsBothNamesNoTokenRequest(t *testing.T) {
	for _, tc := range []struct {
		name  string
		floor bool
		mount string
	}{
		{"floor off, root", false, ""},
		{"floor off, mounted", false, "/as"},
		{"floor on, mounted", true, "/as"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := &countingOIDC{}
			cfg := &flakySessionCfg{cfg: output.SessionConfig{MaxAge: time.Hour, SameSite: http.SameSiteLaxMode, Secure: true}}
			h := adv2Handler(t, cfg, tc.floor, tc.mount, o)
			wire, cookie := adv2Start(t, h)
			if cookie.Name != a9HostCookie {
				t.Fatalf("start set %q, want %q", cookie.Name, a9HostCookie)
			}
			cfg.fail = map[int32]bool{2: true, 3: true, 4: true, 5: true} // call 1 was /oidc/start

			w := a9Callback(h, wire, func(r *http.Request) {
				r.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
				r.AddCookie(&http.Cookie{Name: a9PlainCookie, Value: cookie.Value})
			})
			if w.Code != http.StatusInternalServerError {
				t.Errorf("status=%d, want 500", w.Code)
			}
			if n := o.calls.Load(); n != 0 {
				t.Errorf("%d token request(s) on a policy outage", n)
			}
			if !adv2Burned(w, a9HostCookie, "/", true) {
				t.Errorf("__Host- state cookie not burned: %v", w.Header().Values("Set-Cookie"))
			}
			if !tc.floor {
				path := "/"
				if tc.mount != "" {
					path = tc.mount + "/"
				}
				if !adv2Burned(w, a9PlainCookie, path, false) {
					t.Errorf("unprefixed state cookie not burned at %q: %v", path, w.Header().Values("Set-Cookie"))
				}
			}
			if len(cookiesNamed(w, "test_session")) != 0 {
				t.Errorf("session cookie set on a policy outage")
			}
		})
	}
}

// O3/A9 (R5): every pattern of policy failures across the callback's policy
// reads (a blip at the first read, a failure only later, or both) keeps a
// planted unprefixed cookie from reaching AuthenticateOIDC while Secure is
// configured, and a legitimate sign-in sends at most one token request and
// only after its __Host- cookie is burned.
func TestOIDCCallback_A9_Adv2_PartialOutageSweep(t *testing.T) {
	const reads = 4
	for mask := 0; mask < 1<<reads; mask++ {
		fail := map[int32]bool{}
		for i := 0; i < reads; i++ {
			if mask&(1<<i) != 0 {
				fail[int32(i+2)] = true // call 1 is /oidc/start
			}
		}
		cfgOK := output.SessionConfig{MaxAge: time.Hour, SameSite: http.SameSiteLaxMode, Secure: true}

		// Attacker: own state, planted unprefixed cookie only.
		{
			o := &countingOIDC{}
			cfg := &flakySessionCfg{cfg: cfgOK}
			h := adv2Handler(t, cfg, false, "", o)
			atkWire, atkCookie := adv2Start(t, h)
			cfg.fail = fail
			w := a9Callback(h, atkWire, func(r *http.Request) {
				r.AddCookie(&http.Cookie{Name: a9PlainCookie, Value: atkCookie.Value})
			})
			if o.calls.Load() != 0 || len(cookiesNamed(w, "test_session")) != 0 {
				t.Errorf("mask %04b: planted cookie reached AuthenticateOIDC (status %d, %d calls)", mask, w.Code, o.calls.Load())
			}
		}

		// Victim: legitimate sign-in in flight.
		{
			o := &countingOIDC{}
			cfg := &flakySessionCfg{cfg: cfgOK}
			h := adv2Handler(t, cfg, false, "", o)
			wire, cookie := adv2Start(t, h)
			cfg.fail = fail
			w := a9Callback(h, wire, func(r *http.Request) {
				r.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
			})
			n := o.calls.Load()
			if fail[2] && n != 0 {
				t.Errorf("mask %04b: %d token request(s) though the first policy read failed", mask, n)
			}
			if n > 1 {
				t.Errorf("mask %04b: %d token requests", mask, n)
			}
			if n == 1 && !adv2Burned(w, a9HostCookie, "/", true) {
				t.Errorf("mask %04b: token request sent but the __Host- cookie was not burned", mask)
			}
		}
	}
}
