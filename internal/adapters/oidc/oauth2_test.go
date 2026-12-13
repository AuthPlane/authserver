package oidc_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/authplane/authserver/internal/adapters/oidc"
	"github.com/authplane/authserver/internal/domain"
	"github.com/authplane/authserver/internal/observability"
	"github.com/authplane/authserver/internal/ports/output"
)

// Plain OAuth 2.0 upstream login (oidc.protocol: oauth2). Test names carry the
// acceptance ids of the plain OAuth 2.0 login spec.

const (
	fbClientID     = "1234567890"
	fbClientSecret = "fb-app-secret-0123456789"
	fbAccessToken  = "EAAG-live-access-token-value"
	fbRedirect     = "https://as.example.com/oidc/callback"
	fbVerifier     = "verifier-0123456789-0123456789-0123456789-abc"
)

// mockFacebook is a Facebook-shaped OAuth 2.0 provider: a token endpoint that
// accepts client_secret_post (or Basic, when basic is set) and the PKCE
// verifier, and a Graph-like /me.
type mockFacebook struct {
	t      *testing.T
	server *httptest.Server

	mu            sync.Mutex
	basic         bool   // token endpoint expects HTTP Basic instead of form fields
	requireProof  bool   // /me demands appsecret_proof
	tokenBody     string // overrides the token response body
	tokenStatus   int
	meBody        string // overrides the /me body
	meStatus      int
	tokenRequests []*http.Request
	tokenForms    []url.Values
	meRequests    []*http.Request
	challenge     string // expected PKCE challenge (S256 of fbVerifier)
}

func newMockFacebook(t *testing.T) *mockFacebook {
	t.Helper()
	sum := sha256.Sum256([]byte(fbVerifier))
	m := &mockFacebook{t: t, challenge: base64.RawURLEncoding.EncodeToString(sum[:])}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v21.0/oauth/access_token", m.handleToken)
	mux.HandleFunc("GET /v21.0/me", m.handleMe)
	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockFacebook) handleToken(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	m.mu.Lock()
	m.tokenRequests = append(m.tokenRequests, r.Clone(context.Background()))
	m.tokenForms = append(m.tokenForms, r.PostForm)
	basic, body, status := m.basic, m.tokenBody, m.tokenStatus
	m.mu.Unlock()

	if basic {
		id, secret, ok := r.BasicAuth()
		uid, _ := url.QueryUnescape(id)
		usec, _ := url.QueryUnescape(secret)
		if !ok || uid != fbClientID || usec != fbClientSecret {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
	} else if r.Header.Get("Authorization") != "" || r.PostForm.Get("client_id") != fbClientID || r.PostForm.Get("client_secret") != fbClientSecret {
		http.Error(w, `{"error":{"message":"Error validating client secret."}}`, http.StatusBadRequest)
		return
	}
	if r.PostForm.Get("redirect_uri") != fbRedirect {
		http.Error(w, `{"error":"redirect_uri"}`, http.StatusBadRequest)
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != m.challenge {
		http.Error(w, `{"error":{"message":"Invalid code verifier."}}`, http.StatusBadRequest)
		return
	}
	if status != 0 {
		w.WriteHeader(status)
	}
	if body == "" {
		body = `{"access_token":"` + fbAccessToken + `","token_type":"bearer","expires_in":5183999}`
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(body))
}

func (m *mockFacebook) handleMe(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.meRequests = append(m.meRequests, r.Clone(context.Background()))
	requireProof, body, status := m.requireProof, m.meBody, m.meStatus
	m.mu.Unlock()

	if r.Header.Get("Authorization") != "Bearer "+fbAccessToken {
		http.Error(w, `{"error":{"message":"Invalid OAuth access token."}}`, http.StatusUnauthorized)
		return
	}
	if requireProof && r.URL.Query().Get("appsecret_proof") != oidc.AppsecretProof(fbClientSecret, fbAccessToken) {
		http.Error(w, `{"error":{"message":"API calls from the server require an appsecret_proof argument","type":"GraphMethodException","code":100}}`, http.StatusBadRequest)
		return
	}
	if status != 0 {
		w.WriteHeader(status)
	}
	if body == "" {
		body = `{"id":"10229876543210123","name":"Ana Ruiz","email":"ana@example.com"}`
	}
	_, _ = w.Write([]byte(body))
}

func (m *mockFacebook) cfg() output.OIDCConfig {
	return output.OIDCConfig{
		Enabled:                 true,
		Protocol:                "oauth2",
		ClientID:                fbClientID,
		ClientSecret:            []byte(fbClientSecret),
		RedirectURI:             fbRedirect,
		Scopes:                  []string{"email", "public_profile"},
		AuthorizationEndpoint:   "https://www.facebook.com/v21.0/dialog/oauth",
		TokenEndpoint:           m.server.URL + "/v21.0/oauth/access_token",
		UserinfoEndpoint:        m.server.URL + "/v21.0/me?fields=id,name,email",
		TokenEndpointAuthMethod: "client_secret_post",
		ClaimSubject:            "id",
	}
}

func (m *mockFacebook) provider(cfg output.OIDCConfig, opts ...oidc.Option) *oidc.Provider {
	return oidc.New(oa2Config{cfg: cfg}, oa2Resolver(), oa2Obs(), append([]oidc.Option{oa2Client()}, opts...)...)
}

func (m *mockFacebook) exchange(t *testing.T, cfg output.OIDCConfig) (*output.OIDCTokenResult, error) {
	t.Helper()
	return m.provider(cfg).ExchangeCode(context.Background(), "code-1", "", fbVerifier)
}

func TestOAuth2_A12_FacebookSignIn(t *testing.T) {
	m := newMockFacebook(t)
	res, err := m.exchange(t, m.cfg())
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if res.Subject != "10229876543210123" || res.Name != "Ana Ruiz" || res.Email != "ana@example.com" {
		t.Fatalf("result = %+v", res)
	}
	if res.Issuer != "https://www.facebook.com" {
		t.Fatalf("issuer label = %q, want https://www.facebook.com", res.Issuer)
	}
	me := m.meRequests[0]
	if got := me.URL.Query().Get("fields"); got != "id,name,email" {
		t.Fatalf("/me fields = %q", got)
	}
	if me.URL.Query().Has("access_token") {
		t.Fatal("access token placed in the /me URL")
	}
	if got := m.tokenRequests[0].Header.Get("Accept"); got != "application/json" {
		t.Fatalf("token Accept = %q", got)
	}
}

func TestOAuth2_A5_ValidateMakesNoRequest(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	m := newMockFacebook(t)
	cfg := m.cfg()
	cfg.TokenEndpoint = srv.URL + "/token"
	cfg.UserinfoEndpoint = srv.URL + "/me"
	if err := m.provider(cfg).Validate(context.Background()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if hits != 0 || len(m.tokenRequests) != 0 || len(m.meRequests) != 0 {
		t.Fatalf("Validate made %d upstream requests", hits)
	}
	if got := oidc.IssuerLabel(cfg); got != "https://www.facebook.com" {
		t.Fatalf("IssuerLabel = %q", got)
	}
	cfg.AuthorizationEndpoint = ""
	if err := m.provider(cfg).Validate(context.Background()); err == nil {
		t.Fatal("Validate accepted a config without authorization_endpoint")
	}
}

func TestOAuth2_A7_ClientAuthentication(t *testing.T) {
	t.Run("client_secret_post", func(t *testing.T) {
		m := newMockFacebook(t)
		if _, err := m.exchange(t, m.cfg()); err != nil {
			t.Fatalf("exchange: %v", err)
		}
		r, f := m.tokenRequests[0], m.tokenForms[0]
		if r.Header.Get("Authorization") != "" {
			t.Fatal("client_secret_post sent an Authorization header")
		}
		if f.Get("client_id") != fbClientID || f.Get("client_secret") != fbClientSecret {
			t.Fatalf("form = %v", f)
		}
		if r.URL.RawQuery != "" {
			t.Fatalf("token request URL has a query: %q", r.URL.RawQuery)
		}
	})
	t.Run("client_secret_basic default", func(t *testing.T) {
		m := newMockFacebook(t)
		m.basic = true
		cfg := m.cfg()
		cfg.TokenEndpointAuthMethod = ""
		if _, err := m.exchange(t, cfg); err != nil {
			t.Fatalf("exchange: %v", err)
		}
		if m.tokenForms[0].Has("client_secret") {
			t.Fatal("Basic auth also sent client_secret as a form field")
		}
	})
	t.Run("basic credentials are form-urlencoded", func(t *testing.T) {
		var gotUser, gotPass string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotUser, gotPass, _ = r.BasicAuth()
			http.Error(w, "{}", http.StatusBadRequest)
		}))
		defer srv.Close()
		cfg := output.OIDCConfig{Protocol: "oauth2", ClientID: "a:b%c", ClientSecret: []byte("s:%t"),
			RedirectURI: fbRedirect, AuthorizationEndpoint: "https://idp.example.com/auth",
			TokenEndpoint: srv.URL, UserinfoEndpoint: srv.URL}
		_, _ = oidc.New(oa2Config{cfg: cfg}, oa2Resolver(), oa2Obs(), oa2Client()).ExchangeCode(context.Background(), "c", "", fbVerifier)
		if gotUser != "a%3Ab%25c" || gotPass != "s%3A%25t" {
			t.Fatalf("basic credentials = %q / %q, want form-urlencoded", gotUser, gotPass)
		}
		// Under oidc the credentials stay raw, exactly as before (A1).
		var oidcUser, oidcPass string
		var issuer string
		idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				_, _ = fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":"%[1]s/auth","token_endpoint":"%[1]s/token","jwks_uri":"%[1]s/jwks"}`, issuer)
			case "/jwks":
				_, _ = w.Write([]byte(`{"keys":[]}`))
			default:
				oidcUser, oidcPass, _ = r.BasicAuth()
				http.Error(w, "{}", http.StatusBadRequest)
			}
		}))
		defer idp.Close()
		issuer = idp.URL
		p := oidc.New(oa2Config{cfg: output.OIDCConfig{Issuer: issuer, ClientID: "a-b%c", ClientSecret: []byte("s:%t"), RedirectURI: fbRedirect}}, oa2Resolver(), oa2Obs(), oa2Client())
		_, _ = p.ExchangeCode(context.Background(), "c", "n", fbVerifier)
		if oidcUser != "a-b%c" || oidcPass != "s:%t" {
			t.Fatalf("oidc basic credentials = %q / %q, want the raw values", oidcUser, oidcPass)
		}
	})
}

func TestOAuth2_A8_AppsecretProof(t *testing.T) {
	m := newMockFacebook(t)
	m.requireProof = true
	cfg := m.cfg()
	cfg.UserinfoAppsecretProof = true
	if _, err := m.exchange(t, cfg); err != nil {
		t.Fatalf("exchange with proof: %v", err)
	}
	q := m.meRequests[0].URL.Query()
	if q.Get("fields") != "id,name,email" {
		t.Fatalf("fields query lost: %v", q)
	}
	if q.Get("appsecret_proof") != oidc.AppsecretProof(fbClientSecret, fbAccessToken) {
		t.Fatalf("appsecret_proof = %q", q.Get("appsecret_proof"))
	}

	cfg.UserinfoAppsecretProof = false
	_, err := m.exchange(t, cfg)
	if err == nil || errors.Is(err, domain.ErrOIDCUnavailable) {
		t.Fatalf("without the proof: err = %v, want an auth failure", err)
	}
}

func TestOAuth2_A10_A11_AuthorizationURL(t *testing.T) {
	m := newMockFacebook(t)
	cfg := m.cfg()
	cfg.IncludeGroupsScope = true
	raw, err := m.provider(cfg).AuthorizationURL(context.Background(), "st", "nonce-ignored", "chal")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	if u.Scheme+"://"+u.Host+u.Path != "https://www.facebook.com/v21.0/dialog/oauth" {
		t.Fatalf("endpoint = %s", raw)
	}
	q := u.Query()
	want := map[string]string{"response_type": "code", "client_id": fbClientID, "redirect_uri": fbRedirect,
		"state": "st", "code_challenge": "chal", "code_challenge_method": "S256", "scope": "email public_profile"}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
	for _, k := range []string{"nonce", "connector_id"} {
		if q.Has(k) {
			t.Errorf("unexpected parameter %s", k)
		}
	}
	if strings.Contains(q.Get("scope"), "groups") {
		t.Error("groups scope sent under oauth2")
	}

	cfg.Scopes = nil
	cfg.AuthorizationEndpoint = "https://www.facebook.com/v21.0/dialog/oauth?display=popup&state=x"
	raw, _ = m.provider(cfg).AuthorizationURL(context.Background(), "mine", "", "chal")
	q2, _ := url.Parse(raw)
	if q2.Query().Has("scope") {
		t.Error("scope sent with empty scopes")
	}
	if q2.Query().Get("display") != "popup" || q2.Query()["state"][0] != "mine" || len(q2.Query()["state"]) != 1 {
		t.Errorf("query = %v", q2.Query())
	}
	if len(m.tokenRequests)+len(m.meRequests) != 0 {
		t.Error("building the URL called the provider")
	}
}

func TestOAuth2_A13_TokenResponse(t *testing.T) {
	ok := []string{
		`{"access_token":"` + fbAccessToken + `","token_type":"Bearer"}`,
		`{"access_token":"` + fbAccessToken + `","token_type":"bearer","id_token":"not.a.valid.jwt"}`,
	}
	for _, body := range ok {
		m := newMockFacebook(t)
		m.tokenBody = body
		if _, err := m.exchange(t, m.cfg()); err != nil {
			t.Errorf("body %s: %v", body, err)
		}
	}
	bad := []string{
		`{"token_type":"bearer"}`,
		`{"access_token":123,"token_type":"bearer"}`,
		`{"access_token":"","token_type":"bearer"}`,
		`access_token=x&token_type=bearer`,
		`{"access_token":"x"}`,
		`{"access_token":"x","token_type":"mac"}`,
		`[{"access_token":"x","token_type":"bearer"}]`,
	}
	for _, body := range bad {
		m := newMockFacebook(t)
		m.tokenBody = body
		_, err := m.exchange(t, m.cfg())
		if err == nil || errors.Is(err, domain.ErrOIDCUnavailable) {
			t.Errorf("body %s: err = %v, want auth failure", body, err)
		}
		if len(m.meRequests) != 0 {
			t.Errorf("body %s: /me was called", body)
		}
	}
}

func TestOAuth2_A14_Subject(t *testing.T) {
	m := newMockFacebook(t)
	m.meBody = `{"id":12345678901234567890}`
	res, err := m.exchange(t, m.cfg())
	if err != nil || res.Subject != "12345678901234567890" {
		t.Fatalf("numeric id: %+v %v", res, err)
	}
	bad := []string{
		`{"id":1.5}`, `{"id":1.0}`, `{"id":1e2}`, `{"id":-1}`, `{"id":true}`, `{"id":""}`, `{"id":null}`,
		`{"name":"x"}`, `{"id":{"v":1}}`, `{"ID":"9"}`, `{"Id":"9"}`, `{"id":"1","id":"2"}`,
		`{"id":"1","\u0069d":"2"}`, `{"id":"\ud800"}`, `{"id":"a\u0000b"}`, `{"id":"a\nb"}`,
		`{"id":"` + strings.Repeat("9", 256) + `"}`, `{"id":` + strings.Repeat("9", 256) + `}`, "{\"id\":\"a\xffb\"}", `{"id":"1"}{"id":"2"}`, `{"id":["1"]}`,
	}
	for _, body := range bad {
		m := newMockFacebook(t)
		m.meBody = body
		_, err := m.exchange(t, m.cfg())
		if err == nil || errors.Is(err, domain.ErrOIDCUnavailable) {
			t.Errorf("body %q: err = %v, want auth failure", body, err)
		}
	}
}

func TestOAuth2_A15_EmailOptional(t *testing.T) {
	for _, body := range []string{`{"id":"1","name":"N"}`, `{"id":"1","email":7}`,
		`{"id":"1","email":"a\u0000@example.com"}`, `{"id":"1","email":"` + strings.Repeat("a", 321) + `"}`} {
		m := newMockFacebook(t)
		m.meBody = body
		res, err := m.exchange(t, m.cfg())
		if err != nil || res.Email != "" {
			t.Errorf("body %s: %+v %v", body, res, err)
		}
	}
}

func TestOAuth2_A16_RedirectsNotFollowed(t *testing.T) {
	var hits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(`{"id":"1","access_token":"x","token_type":"bearer"}`))
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/latest/meta-data", http.StatusFound)
	}))
	defer redirect.Close()
	for _, which := range []string{"token", "me"} {
		m := newMockFacebook(t)
		cfg := m.cfg()
		if which == "token" {
			cfg.TokenEndpoint = redirect.URL
		} else {
			cfg.UserinfoEndpoint = redirect.URL
		}
		// testClient follows redirects on its own; the provider must not.
		_, err := m.exchange(t, cfg)
		if err == nil || errors.Is(err, domain.ErrOIDCUnavailable) {
			t.Errorf("%s 302: err = %v, want auth failure", which, err)
		}
	}
	if hits != 0 {
		t.Fatalf("a redirect was followed (%d requests reached the target)", hits)
	}
}

func TestOAuth2_A16_LimitsAndStatus(t *testing.T) {
	huge := `{"id":"1"}` + strings.Repeat(" ", 1<<20)
	authFail := []struct {
		name   string
		token  bool
		body   string
		status int
	}{
		{"me oversized", false, huge, 0},
		{"me array", false, `[{"id":"1"}]`, 0},
		{"me not json", false, `hello`, 0},
		{"me 204", false, "", http.StatusNoContent},
		{"me 302", false, "", http.StatusFound},
		{"token oversized", true, `{"access_token":"x","token_type":"bearer"}` + strings.Repeat(" ", 1<<20), 0},
		{"token 302", true, "", http.StatusFound},
	}
	for _, c := range authFail {
		t.Run(c.name, func(t *testing.T) {
			m := newMockFacebook(t)
			if c.token {
				m.tokenBody, m.tokenStatus = c.body, c.status
			} else {
				m.meBody, m.meStatus = c.body, c.status
			}
			_, err := m.exchange(t, m.cfg())
			if err == nil || errors.Is(err, domain.ErrOIDCUnavailable) {
				t.Fatalf("err = %v, want auth failure", err)
			}
			if c.token && len(m.meRequests) != 0 {
				t.Fatal("/me called after a bad token response")
			}
		})
	}
	for _, c := range []struct {
		name  string
		token bool
	}{{"token 503", true}, {"me 503", false}} {
		t.Run(c.name, func(t *testing.T) {
			m := newMockFacebook(t)
			if c.token {
				m.tokenStatus, m.tokenBody = http.StatusServiceUnavailable, "{}"
			} else {
				m.meStatus, m.meBody = http.StatusServiceUnavailable, "{}"
			}
			if _, err := m.exchange(t, m.cfg()); !errors.Is(err, domain.ErrOIDCUnavailable) {
				t.Fatalf("err = %v, want ErrOIDCUnavailable", err)
			}
		})
	}
	t.Run("me connection refused", func(t *testing.T) {
		m := newMockFacebook(t)
		l, _ := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
		addr := l.Addr().String()
		_ = l.Close()
		cfg := m.cfg()
		cfg.UserinfoEndpoint = "http://" + addr + "/me?fields=id"
		if _, err := m.exchange(t, cfg); !errors.Is(err, domain.ErrOIDCUnavailable) {
			t.Fatalf("err = %v, want ErrOIDCUnavailable", err)
		}
	})
	t.Run("ssrf guard refuses a private address", func(t *testing.T) {
		m := newMockFacebook(t)
		cfg := m.cfg()
		cfg.UserinfoEndpoint = m.server.URL + "/v21.0/me"
		// The production client (no WithHTTPClient) dials through the SSRF guard.
		p := oidc.New(oa2Config{cfg: cfg}, oa2Resolver(), oa2Obs())
		_, err := p.GetUserInfo(context.Background(), fbAccessToken)
		if !errors.Is(err, domain.ErrOIDCUnavailable) {
			t.Fatalf("err = %v, want ErrOIDCUnavailable", err)
		}
	})
}

// A18: no log line or span carries the access token, the client secret or
// the appsecret proof, on success or failure.
func TestOAuth2_A18_NoSecretsInTelemetry(t *testing.T) {
	var logs bytes.Buffer
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	o := observability.NewNoop()
	o.Logger = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	o.Tracer = tp.Tracer("test")

	run := func(m *mockFacebook, cfg output.OIDCConfig) {
		p := oidc.New(oa2Config{cfg: cfg}, oa2Resolver(), o, oa2Client())
		_, _ = p.ExchangeCode(context.Background(), "code", "", fbVerifier)
	}
	m := newMockFacebook(t)
	m.requireProof = true
	cfg := m.cfg()
	cfg.UserinfoAppsecretProof = true
	run(m, cfg) // success

	m2 := newMockFacebook(t)
	m2.meStatus, m2.meBody = http.StatusUnauthorized, `{"error":"bad token `+fbAccessToken+`"}`
	cfg2 := m2.cfg()
	cfg2.UserinfoAppsecretProof = true
	run(m2, cfg2) // /me 401 echoing the token

	l, _ := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	_ = l.Close()
	m3 := newMockFacebook(t)
	cfg3 := m3.cfg()
	cfg3.UserinfoAppsecretProof = true
	cfg3.UserinfoEndpoint = "http://" + addr + "/me?fields=id"
	run(m3, cfg3) // /me connection refused

	var dump strings.Builder
	dump.WriteString(logs.String())
	var sawExchange, sawUserinfo bool
	for _, s := range rec.Ended() {
		fmt.Fprintf(&dump, "%s %v %v\n", s.Name(), s.Status(), s.Attributes())
		for _, e := range s.Events() {
			fmt.Fprintf(&dump, "%s %v\n", e.Name, e.Attributes)
		}
		switch s.Name() {
		case "OIDC.ExchangeCode":
			for _, a := range s.Attributes() {
				if a.Key == "oidc.protocol" && a.Value.AsString() == "oauth2" {
					sawExchange = true
				}
			}
		case "OIDC.userinfo":
			for _, a := range s.Attributes() {
				if a.Key == "http.response.status_code" {
					sawUserinfo = true
				}
			}
		}
	}
	if !sawExchange || !sawUserinfo {
		t.Fatalf("spans missing: exchange with oidc.protocol=%v, userinfo with status=%v", sawExchange, sawUserinfo)
	}
	proof := oidc.AppsecretProof(fbClientSecret, fbAccessToken)
	for _, secret := range []string{fbAccessToken, fbClientSecret, proof} {
		if strings.Contains(dump.String(), secret) {
			t.Errorf("telemetry contains a secret %q", secret[:6])
		}
	}
}

// Helpers of this untagged test file (provider_test.go's are integration-only).

type oa2Config struct {
	cfg output.OIDCConfig
}

func (s oa2Config) Config(context.Context) (output.OIDCConfig, error) { return s.cfg, nil }

type oa2SecretResolver struct{}

func (oa2SecretResolver) Resolve(_ context.Context, src output.SecretSource) (string, error) {
	return string(src.Data), nil
}

func oa2Resolver() output.SecretResolver { return oa2SecretResolver{} }

func oa2Obs() *observability.Provider { return observability.NewNoop() }

func oa2Client() oidc.Option {
	return oidc.WithHTTPClient(&http.Client{Timeout: 10 * time.Second})
}
