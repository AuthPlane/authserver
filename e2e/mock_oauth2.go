//go:build e2e

package e2e

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// MockFacebook is an in-process Facebook-shaped plain OAuth 2.0 provider
// for the oidc.protocol: oauth2 topology: Facebook Login's authorize dialog,
// Graph's oauth/access_token and /me under a pinned version path. AuthPlane
// talks to it through the production OIDC adapter.
//
// The token endpoint accepts client_secret_post only (no Authorization
// header), an exact redirect_uri, a one-use code and a PKCE verifier matching
// the challenge. /me requires the access token as a Bearer header and, when
// RequireProof is set, Graph's appsecret_proof.
type MockFacebook struct {
	Server       *httptest.Server
	ClientID     string
	ClientSecret string
	AccessToken  string

	mu           sync.Mutex
	requireProof bool
	me           string // next /me body
	tokenBody    string // overrides the next token response body ("" = default)
	codes        map[string]fbPendingCode
	tokenCalls   int
	meCalls      int
	authorize    []url.Values

	// Served records every token and /me body the AS's HTTP client read,
	// tapped on the client side (see Tap), for the schema checks.
	Served []TappedResponse
}

// TappedResponse is one upstream response the AS read.
type TappedResponse struct {
	Kind   string // "token" or "me"
	Status int
	Body   []byte
}

type fbPendingCode struct {
	challenge   string
	redirectURI string
}

// FacebookVersion is the Graph API version path the mock serves.
const FacebookVersion = "v21.0"

// NewMockFacebook starts the provider.
func NewMockFacebook(t *testing.T, clientID, clientSecret string) *MockFacebook {
	t.Helper()
	m := &MockFacebook{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		AccessToken:  "EAAG" + randHex(24),
		me:           `{"id":"10229876543210123","name":"Ana Ruiz","email":"ana@example.com"}`,
		codes:        map[string]fbPendingCode{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /"+FacebookVersion+"/dialog/oauth", m.handleAuthorize)
	mux.HandleFunc("POST /"+FacebookVersion+"/oauth/access_token", m.handleToken)
	mux.HandleFunc("GET /"+FacebookVersion+"/me", m.handleMe)
	m.Server = httptest.NewServer(mux)
	t.Cleanup(m.Server.Close)
	return m
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// AuthorizationEndpoint, TokenEndpoint and UserinfoEndpoint are the URLs of
// the recipe's oidc: block, pointed at the mock.
func (m *MockFacebook) AuthorizationEndpoint() string {
	return m.Server.URL + "/" + FacebookVersion + "/dialog/oauth"
}

func (m *MockFacebook) TokenEndpoint() string {
	return m.Server.URL + "/" + FacebookVersion + "/oauth/access_token"
}

func (m *MockFacebook) UserinfoEndpoint() string {
	return m.Server.URL + "/" + FacebookVersion + "/me?fields=id,name,email"
}

// SetMe sets the /me body served from now on.
func (m *MockFacebook) SetMe(body string) { m.mu.Lock(); m.me = body; m.mu.Unlock() }

// SetNextTokenBody overrides the next successful token response body.
func (m *MockFacebook) SetNextTokenBody(body string) { m.mu.Lock(); m.tokenBody = body; m.mu.Unlock() }

// RequireProof makes /me demand appsecret_proof ("Require App Secret").
func (m *MockFacebook) RequireProof(on bool) { m.mu.Lock(); m.requireProof = on; m.mu.Unlock() }

// TokenCalls is the number of token endpoint requests received.
func (m *MockFacebook) TokenCalls() int { m.mu.Lock(); defer m.mu.Unlock(); return m.tokenCalls }

// MeCalls is the number of /me requests received.
func (m *MockFacebook) MeCalls() int { m.mu.Lock(); defer m.mu.Unlock(); return m.meCalls }

// AuthorizeRequests returns the query of every authorize request.
func (m *MockFacebook) AuthorizeRequests() []url.Values {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]url.Values(nil), m.authorize...)
}

// Redeem exchanges code at the token endpoint as a client that knows the
// client secret would (an attacker's own client in the injection test).
func (m *MockFacebook) Redeem(code, redirectURI, verifier string) int {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI},
		"code_verifier": {verifier}, "client_id": {m.ClientID}, "client_secret": {m.ClientSecret}}
	resp, err := http.PostForm(m.TokenEndpoint(), form)
	if err != nil {
		return 0
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func (m *MockFacebook) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	m.mu.Lock()
	m.authorize = append(m.authorize, q)
	m.mu.Unlock()
	switch {
	case repeatedParam(q) != "":
		http.Error(w, "repeated parameter", http.StatusBadRequest)
		return
	case q.Get("response_type") != "code", q.Get("client_id") != m.ClientID, q.Get("redirect_uri") == "":
		http.Error(w, "bad authorize request", http.StatusBadRequest)
		return
	case !isVSCHAR(q.Get("state")):
		http.Error(w, "state must be 1*VSCHAR", http.StatusBadRequest)
		return
	case !pkceChallengeRE.MatchString(q.Get("code_challenge")), q.Get("code_challenge_method") != "S256":
		http.Error(w, "PKCE S256 required", http.StatusBadRequest)
		return
	}
	target, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	code := randHex(16)
	m.mu.Lock()
	m.codes[code] = fbPendingCode{challenge: q.Get("code_challenge"), redirectURI: q.Get("redirect_uri")}
	m.mu.Unlock()
	v := target.Query()
	v.Set("code", code)
	v.Set("state", q.Get("state"))
	target.RawQuery = v.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound) //nolint:gosec // G710: a test IdP redirects to the client's redirect_uri by protocol
}

func graphError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": msg, "type": "OAuthException", "code": 100}})
}

func (m *MockFacebook) handleToken(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	m.mu.Lock()
	m.tokenCalls++
	pending, found := m.codes[r.PostForm.Get("code")]
	delete(m.codes, r.PostForm.Get("code")) // one use, whatever the outcome
	override := m.tokenBody
	m.tokenBody = ""
	m.mu.Unlock()

	switch {
	case r.Header.Get("Authorization") != "":
		graphError(w, http.StatusBadRequest, "client_secret_post only")
	case r.PostForm.Get("client_id") != m.ClientID || r.PostForm.Get("client_secret") != m.ClientSecret:
		graphError(w, http.StatusBadRequest, "Error validating client secret.")
	case !found:
		graphError(w, http.StatusBadRequest, "This authorization code has been used.")
	case r.PostForm.Get("redirect_uri") != pending.redirectURI:
		graphError(w, http.StatusBadRequest, "redirect_uri mismatch")
	case !pkceMatches(r.PostForm.Get("code_verifier"), pending.challenge):
		graphError(w, http.StatusBadRequest, "Invalid code verifier.")
	default:
		body := override
		if body == "" {
			body = `{"access_token":"` + m.AccessToken + `","token_type":"bearer","expires_in":5183999}`
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}

// AppsecretProof is hex(HMAC-SHA256(client secret, access token)).
func (m *MockFacebook) AppsecretProof() string {
	h := hmac.New(sha256.New, []byte(m.ClientSecret))
	h.Write([]byte(m.AccessToken))
	return hex.EncodeToString(h.Sum(nil))
}

func (m *MockFacebook) handleMe(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.meCalls++
	requireProof, body := m.requireProof, m.me
	m.mu.Unlock()
	if r.URL.Query().Has("access_token") || r.Header.Get("Authorization") != "Bearer "+m.AccessToken {
		graphError(w, http.StatusUnauthorized, "Invalid OAuth access token.")
		return
	}
	if requireProof && !hmac.Equal([]byte(r.URL.Query().Get("appsecret_proof")), []byte(m.AppsecretProof())) {
		graphError(w, http.StatusBadRequest, "API calls from the server require an appsecret_proof argument")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(body))
}

// Tap wraps the AS's upstream HTTP client so every token and /me response it
// reads is recorded in Served.
func (m *MockFacebook) Tap(inner http.RoundTripper) http.RoundTripper {
	return tapTransport{inner: inner, m: m}
}

type tapTransport struct {
	inner http.RoundTripper
	m     *MockFacebook
}

func (t tapTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.inner.RoundTrip(r)
	if err != nil {
		return resp, err
	}
	kind := ""
	switch {
	case strings.HasSuffix(r.URL.Path, "/oauth/access_token"):
		kind = "token"
	case strings.HasSuffix(r.URL.Path, "/me"):
		kind = "me"
	default:
		return resp, nil
	}
	body, rerr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if rerr == nil {
		t.m.mu.Lock()
		t.m.Served = append(t.m.Served, TappedResponse{Kind: kind, Status: resp.StatusCode, Body: body})
		t.m.mu.Unlock()
	}
	return resp, nil
}

// ServedResponses returns a copy of what the tap recorded.
func (m *MockFacebook) ServedResponses() []TappedResponse {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]TappedResponse(nil), m.Served...)
}
