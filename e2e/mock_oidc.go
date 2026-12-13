//go:build e2e

package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
)

// MockOIDCProvider is an in-process upstream OpenID Provider for the
// oidc-federated-login topology. It serves discovery, JWKS, an authorize
// endpoint that immediately redirects back with a code, and a token endpoint
// that returns a signed ID token. The AS talks to it through the production
// OIDC adapter (internal/adapters/oidc), so ID-token verification is the
// real code path, not a stub.
//
// It follows RFC 7636: /authorize requires the OIDC parameters
// and an S256 code_challenge, and /token answers invalid_grant unless the
// code_verifier hashes to the stored challenge. It records the state each
// /authorize saw and the verifier each authenticated /token call carried.
//
// A test sets the identity the next login asserts with SetNextIdentity and,
// to probe the verifier, bends the next ID token with SetNextTamper.
type MockOIDCProvider struct {
	Server       *httptest.Server
	Issuer       string
	ClientID     string
	ClientSecret string

	key      *ecdsa.PrivateKey
	kid      string
	rogueKey *ecdsa.PrivateKey

	mu       sync.Mutex
	next     OIDCIdentity
	tamper   OIDCTamper
	codes    map[string]oidcPendingCode
	tokenHit int
	states   []string
	verifier []string
}

// OIDCIdentity is the set of claims the next ID token asserts.
type OIDCIdentity struct {
	Subject string
	Email   string // empty omits the claim
	Name    string
}

// OIDCTamper bends one aspect of the next ID token. The zero value issues a
// well-formed token.
type OIDCTamper struct {
	Issuer      string // override iss
	Audience    string // override aud
	Nonce       string // override nonce (the one bound at authorize is used otherwise)
	Expired     bool   // exp in the past
	RogueKey    bool   // sign with a key the JWKS does not publish, same kid
	OmitSubject bool
	// WrongChallenge makes /authorize store a code_challenge no verifier can
	// match, simulating a broken verifier round trip.
	WrongChallenge bool
}

type oidcPendingCode struct {
	nonce       string
	challenge   string
	redirectURI string
	identity    OIDCIdentity
	tamper      OIDCTamper
}

// NewMockOIDCProvider starts the provider. clientID/clientSecret are the
// credentials the AS is configured with; the token endpoint enforces them.
func NewMockOIDCProvider(t *testing.T, clientID, clientSecret string) *MockOIDCProvider {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("mock oidc: generate key: %v", err)
	}
	rogue, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("mock oidc: generate rogue key: %v", err)
	}
	m := &MockOIDCProvider{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		key:          key,
		rogueKey:     rogue,
		kid:          "mock-oidc-kid",
		codes:        map[string]oidcPendingCode{},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                m.Issuer,
			"authorization_endpoint":                m.Issuer + "/authorize",
			"token_endpoint":                        m.Issuer + "/token",
			"jwks_uri":                              m.Issuer + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"ES256"},
			"scopes_supported":                      []string{"openid", "email", "profile"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
			Key: &key.PublicKey, KeyID: m.kid, Algorithm: string(jose.ES256), Use: "sig",
		}}})
	})
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		state := q.Get("state")
		m.mu.Lock()
		m.states = append(m.states, state)
		m.mu.Unlock()
		if msg := checkAuthorize(q, m.ClientID); msg != "" {
			http.Error(w, msg, http.StatusBadRequest)
			return
		}
		target, err := url.Parse(q.Get("redirect_uri"))
		if err != nil {
			http.Error(w, "bad redirect_uri", http.StatusBadRequest)
			return
		}
		buf := make([]byte, 12)
		_, _ = rand.Read(buf)
		code := hex.EncodeToString(buf)
		m.mu.Lock()
		pending := oidcPendingCode{
			nonce:       q.Get("nonce"),
			challenge:   q.Get("code_challenge"),
			redirectURI: q.Get("redirect_uri"),
			identity:    m.next,
			tamper:      m.tamper,
		}
		if pending.tamper.WrongChallenge {
			pending.challenge = "no-verifier-hashes-to-this"
		}
		m.codes[code] = pending
		m.tamper = OIDCTamper{}
		m.mu.Unlock()
		v := target.Query()
		v.Set("code", code)
		v.Set("state", state)
		target.RawQuery = v.Encode()
		http.Redirect(w, r, target.String(), http.StatusFound) //nolint:gosec // G710: a test IdP redirects to the client's redirect_uri by protocol
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		id, secret, ok := r.BasicAuth()
		if !ok || id != m.ClientID || secret != m.ClientSecret {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client"})
			return
		}
		verifier := r.PostForm.Get("code_verifier")
		m.mu.Lock()
		m.tokenHit++
		m.verifier = append(m.verifier, verifier)
		pending, found := m.codes[r.PostForm.Get("code")]
		delete(m.codes, r.PostForm.Get("code")) // one use, whatever the outcome
		m.mu.Unlock()
		if p := repeatedParam(r.PostForm); p != "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request"})
			return
		}
		if r.PostForm.Get("grant_type") != "authorization_code" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unsupported_grant_type"})
			return
		}
		if !found || r.PostForm.Get("redirect_uri") != pending.redirectURI || !pkceMatches(verifier, pending.challenge) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		idToken, err := m.sign(pending)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "upstream-at-" + pending.identity.Subject,
			"token_type":   "Bearer",
			"expires_in":   300,
			"id_token":     idToken,
		})
	})

	m.Server = httptest.NewServer(mux)
	t.Cleanup(m.Server.Close)
	m.Issuer = m.Server.URL
	return m
}

// SetNextIdentity sets the identity the next /authorize round asserts.
func (m *MockOIDCProvider) SetNextIdentity(id OIDCIdentity) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.next = id
}

// SetNextTamper bends the ID token minted for the next /authorize round only.
func (m *MockOIDCProvider) SetNextTamper(tp OIDCTamper) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tamper = tp
}

// TokenRequests counts the token-endpoint calls the AS made.
func (m *MockOIDCProvider) TokenRequests() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tokenHit
}

// AuthorizeStates returns the state value of every /authorize call, in order.
func (m *MockOIDCProvider) AuthorizeStates() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.states...)
}

// TokenVerifiers returns the code_verifier of every authenticated /token
// call, in order ("" when absent).
func (m *MockOIDCProvider) TokenVerifiers() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.verifier...)
}

// checkAuthorize returns why an /authorize request is refused, or "".
func checkAuthorize(q url.Values, clientID string) string {
	if p := repeatedParam(q); p != "" {
		return p + " sent more than once"
	}
	switch {
	case q.Get("response_type") != "code":
		return "response_type must be code"
	case q.Get("client_id") != clientID:
		return "unknown client_id"
	case q.Get("redirect_uri") == "":
		return "redirect_uri required"
	case !hasScope(q.Get("scope"), "openid"):
		return "scope must contain openid"
	case !isVSCHAR(q.Get("state")):
		return "state must be 1*VSCHAR"
	case q.Get("nonce") == "":
		return "nonce required"
	case !pkceChallengeRE.MatchString(q.Get("code_challenge")):
		return "code_challenge must be 43 base64url characters"
	case q.Get("code_challenge_method") != "S256":
		return "code_challenge_method must be S256"
	}
	return ""
}

// RFC 7636 §4.1 verifier syntax and §4.2 S256 challenge shape.
var (
	pkceVerifierRE  = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	pkceChallengeRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// repeatedParam names a parameter sent more than once (RFC 6749 §3.1), or "".
func repeatedParam(v url.Values) string {
	for k, vs := range v {
		if len(vs) > 1 {
			return k
		}
	}
	return ""
}

func hasScope(scope, want string) bool {
	for _, s := range strings.Fields(scope) {
		if s == want {
			return true
		}
	}
	return false
}

// isVSCHAR reports whether s is RFC 6749 Appendix A.5 1*VSCHAR (%x20-7E),
// narrowed to %x21-7E: a space in state cannot survive the round trip intact.
func isVSCHAR(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// pkceMatches is RFC 7636 S256: BASE64URL(SHA256(verifier)) == challenge.
func pkceMatches(verifier, challenge string) bool {
	if !pkceVerifierRE.MatchString(verifier) || challenge == "" {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	got := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(challenge)) == 1
}

func (m *MockOIDCProvider) sign(p oidcPendingCode) (string, error) {
	signKey := m.key
	if p.tamper.RogueKey {
		signKey = m.rogueKey
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: signKey},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), m.kid),
	)
	if err != nil {
		return "", err
	}
	now := time.Now()
	claims := map[string]any{
		"iss":   m.Issuer,
		"sub":   p.identity.Subject,
		"aud":   m.ClientID,
		"iat":   now.Unix(),
		"exp":   now.Add(5 * time.Minute).Unix(),
		"nonce": p.nonce,
	}
	if p.identity.Email != "" {
		claims["email"] = p.identity.Email
	}
	if p.identity.Name != "" {
		claims["name"] = p.identity.Name
	}
	if p.tamper.Issuer != "" {
		claims["iss"] = p.tamper.Issuer
	}
	if p.tamper.Audience != "" {
		claims["aud"] = p.tamper.Audience
	}
	if p.tamper.Nonce != "" {
		claims["nonce"] = p.tamper.Nonce
	}
	if p.tamper.Expired {
		claims["iat"] = now.Add(-time.Hour).Unix()
		claims["exp"] = now.Add(-30 * time.Minute).Unix()
	}
	if p.tamper.OmitSubject {
		delete(claims, "sub")
	}
	return josejwt.Signed(signer).Claims(claims).Serialize()
}
