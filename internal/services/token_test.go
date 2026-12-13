//go:build integration

package services_test

import (
	"context"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"github.com/authplane/authserver/internal/adapters/keyfile"
	"github.com/authplane/authserver/internal/adapters/sqlite"
	"github.com/authplane/authserver/internal/adapters/static"
	"github.com/authplane/authserver/internal/crypto"
	"github.com/authplane/authserver/internal/domain"
	"github.com/authplane/authserver/internal/domain/audit"
	"github.com/authplane/authserver/internal/domain/client"
	"github.com/authplane/authserver/internal/domain/session"
	"github.com/authplane/authserver/internal/domain/token"
	"github.com/authplane/authserver/internal/domain/user"
	"github.com/authplane/authserver/internal/observability"
	"github.com/authplane/authserver/internal/ports/input"
	"github.com/authplane/authserver/internal/ports/output"
	"github.com/authplane/authserver/internal/services"
	"github.com/authplane/authserver/testdata"
)

type tokenTestSetup struct {
	tokenSvc *services.TokenService
	jwksSvc  *services.JWKSService
	auditSvc *services.AuditService
	h        *testdata.TestHelper
	// obs is the provider the service was built from. Exposed so a test can
	// swap a collectable instrument onto obs.Metrics before driving a grant.
	obs *observability.Provider
}

// tokenTestOverrides lets a test substitute the stores or the observability
// provider the token service is built with. Nil fields keep the defaults.
// A test that wraps one store (e.g. to inject a failure) passes the same
// *sqlite.Stores it built the wrapper from, so the wrapper and the rest of
// the service share one database.
type tokenTestOverrides struct {
	stores     *sqlite.Stores          // nil → testdata.SetupTestStores(t)
	tokens     output.TokenStore       // nil → stores.Token
	revocation output.RevocationStore  // nil → stores.Revocation
	obs        *observability.Provider // nil → testObs()
}

func newTokenTestSetup(t *testing.T) *tokenTestSetup {
	t.Helper()
	return newTokenTestSetupWithTokenConfig(t, static.NewTokenConfigProvider(output.TokenConfig{
		AccessTokenExpiry:  15 * time.Minute,
		RefreshTokenExpiry: 24 * time.Hour,
	}))
}

func newTokenTestSetupWithTokenConfig(t *testing.T, tokenConfig output.TokenConfigProvider) *tokenTestSetup {
	t.Helper()
	return newTokenTestSetupWithOverrides(t, tokenConfig, tokenTestOverrides{})
}

func newTokenTestSetupWithOverrides(t *testing.T, tokenConfig output.TokenConfigProvider, ov tokenTestOverrides) *tokenTestSetup {
	t.Helper()
	stores := ov.stores
	if stores == nil {
		stores = testdata.SetupTestStores(t)
	}
	obs := ov.obs
	if obs == nil {
		obs = testObs()
	}
	var tokens output.TokenStore = stores.Token
	if ov.tokens != nil {
		tokens = ov.tokens
	}
	var revocation output.RevocationStore = stores.Revocation
	if ov.revocation != nil {
		revocation = ov.revocation
	}

	// Create the test user referenced by createSessionWithCode (UserID: "user-42").
	now := time.Now().UTC()
	testUser := &user.User{
		ID:        "user-42",
		Email:     "user42@example.com",
		Role:      user.RoleUser,
		Status:    user.StatusActive,
		Provider:  user.ProviderLocal,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := stores.User.Create(context.Background(), testUser); err != nil {
		t.Fatalf("create test user: %v", err)
	}

	dir := t.TempDir()
	ks, err := keyfile.New(dir, obs)
	if err != nil {
		t.Fatalf("keyfile: %v", err)
	}

	jwksSvc := services.NewJWKSService(ks, nil, "ES256", obs)
	auditSvc := services.NewAuditService(stores.Audit, obs)

	mintIssuer := services.NewMintIssuer(jwksSvc, stores.Issuance, staticIssuerForTest("https://auth.example.com"), obs)

	tokenSvc := services.NewTokenService(
		stores.Session, tokens, stores.Client, stores.User,
		jwksSvc, mintIssuer, tokenConfig, obs, auditSvc,
		revocation, services.NewStaticResourceLister(nil),
	)

	return &tokenTestSetup{
		tokenSvc: tokenSvc,
		jwksSvc:  jwksSvc,
		auditSvc: auditSvc,
		h:        &testdata.TestHelper{Stores: stores},
		obs:      obs,
	}
}

// createSessionWithCode creates a client and auth session with a code hash for testing token exchange.
func (s *tokenTestSetup) createSessionWithCode(t *testing.T, isPublic bool) (*client.Client, *session.AuthSession, string, string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()

	// Create client.
	c := &client.Client{
		ID:                      crypto.GenerateClientID(),
		Name:                    "Token Test Client",
		RedirectURIs:            []string{"https://app.example.com/callback"},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "none",
		Status:                  client.StatusActive,
		RegistrationSource:      client.SourceDCR,
		IssuedAt:                now,
		UpdatedAt:               now,
	}

	var clientSecret string
	if !isPublic {
		clientSecret = crypto.GenerateClientSecret()
		hash, _ := crypto.HashBcrypt(clientSecret)
		c.SecretHash = hash
		c.TokenEndpointAuthMethod = "client_secret_basic"
	}

	if err := s.h.Stores.Client.Create(ctx, c); err != nil {
		t.Fatalf("create client: %v", err)
	}

	// Generate PKCE verifier + challenge.
	verifier := crypto.GenerateVerifier()
	challenge := crypto.ComputeS256Challenge(verifier)

	// Generate auth code + hash.
	code := crypto.GenerateAuthCode()
	codeHash := crypto.HashSHA256(code)

	// Create session with code hash.
	sess := &session.AuthSession{
		ID:                  crypto.GenerateRandomString(16),
		ClientID:            c.ID,
		UserID:              "user-42",
		RedirectURI:         "https://app.example.com/callback",
		Scope:               "tools/query",
		Resource:            "https://mcp.example.com",
		State:               "state-123",
		CodeHash:            codeHash,
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		ExpiresAt:           now.Add(session.AuthCodeTTL),
		CreatedAt:           now,
	}

	if err := s.h.Stores.Session.Create(ctx, sess); err != nil {
		t.Fatalf("create session: %v", err)
	}

	return c, sess, code, verifier
}

// failingTokenConfigProvider is an output.TokenConfigProvider whose Config
// always errors, used to assert TokenService fails closed on a token-config
// resolution error rather than minting with a zero (never-expiring) TTL.
type failingTokenConfigProvider struct{ err error }

func (p failingTokenConfigProvider) Config(context.Context) (output.TokenConfig, error) {
	return output.TokenConfig{}, p.err
}

func TestToken_ExchangeCode_TokenConfigError_FailsClosed(t *testing.T) {
	wantErr := errors.New("token config unavailable")
	setup := newTokenTestSetupWithTokenConfig(t, failingTokenConfigProvider{err: wantErr})
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	resp, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if err == nil {
		t.Fatal("expected error when token config resolution fails, got nil")
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected error wrapping %v, got %v", wantErr, err)
	}
	if resp != nil {
		t.Fatalf("expected nil response on failure, got %+v", resp)
	}
}

// toggleTokenConfigProvider returns cfg until *failNow is set, then errors.
// Lets a test mint tokens with a working config, then flip resolution to fail.
type toggleTokenConfigProvider struct {
	cfg     output.TokenConfig
	failNow *bool
	err     error
}

func (p *toggleTokenConfigProvider) Config(context.Context) (output.TokenConfig, error) {
	if *p.failNow {
		return output.TokenConfig{}, p.err
	}
	return p.cfg, nil
}

// TestToken_Refresh_TokenConfigError_DoesNotConsumeRefresh asserts the
// resolve-before-consume invariant on the refresh path: a token-config
// resolution error must fail the request WITHOUT burning the old refresh token,
// so the same token still rotates once config recovers. (The default build is
// byte-identical since the static provider never errors; this guards the
// substitute-provider path.)
func TestToken_Refresh_TokenConfigError_DoesNotConsumeRefresh(t *testing.T) {
	failNow := false
	wantErr := errors.New("token config unavailable")
	prov := &toggleTokenConfigProvider{
		cfg:     output.TokenConfig{AccessTokenExpiry: 15 * time.Minute, RefreshTokenExpiry: 24 * time.Hour},
		failNow: &failNow,
		err:     wantErr,
	}
	setup := newTokenTestSetupWithTokenConfig(t, prov)
	initial, c, _ := setup.exchangeForTokens(t, true)

	// Config resolution fails: refresh must error and must NOT consume the token.
	failNow = true
	if _, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	}); err == nil || !errors.Is(err, wantErr) {
		t.Fatalf("expected error wrapping %v on config failure, got %v", wantErr, err)
	}

	// Recover config: the SAME refresh token must still rotate, proving the
	// failed attempt did not burn it (had it been consumed, this would surface
	// as reuse detection / ErrFamilyRevoked).
	failNow = false
	rotated, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if err != nil {
		t.Fatalf("refresh token was consumed by the failed attempt: %v", err)
	}
	if rotated.AccessToken == "" || rotated.RefreshToken == "" {
		t.Fatal("expected new access + refresh tokens after config recovery")
	}
}

func TestToken_ExchangeCode_FullFlow(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	resp, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	if resp.AccessToken == "" {
		t.Error("access_token is empty")
	}
	if resp.TokenType != "Bearer" {
		t.Errorf("token_type: got %q", resp.TokenType)
	}
	if resp.ExpiresIn != 900 {
		t.Errorf("expires_in: got %d, want 900", resp.ExpiresIn)
	}
	if resp.RefreshToken == "" {
		t.Error("refresh_token is empty")
	}
	if resp.Scope != "tools/query" {
		t.Errorf("scope: got %q", resp.Scope)
	}

	// Verify JWT claims.
	jwks, err := setup.jwksSvc.BuildJWKS(context.Background())
	if err != nil {
		t.Fatalf("build jwks: %v", err)
	}

	claims, err := crypto.VerifyAccessToken(resp.AccessToken, jwks)
	if err != nil {
		t.Fatalf("verify jwt: %v", err)
	}

	if claims.Issuer != "https://auth.example.com" {
		t.Errorf("iss: got %q", claims.Issuer)
	}
	if claims.Subject != "user-42" {
		t.Errorf("sub: got %q", claims.Subject)
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != "https://mcp.example.com" {
		t.Errorf("aud: got %v", claims.Audience)
	}
	if claims.ClientID != c.ID {
		t.Errorf("client_id: got %q", claims.ClientID)
	}
	if claims.Scope != "tools/query" {
		t.Errorf("scope: got %q", claims.Scope)
	}
	if claims.JTI == "" {
		t.Error("jti is empty")
	}

	// Matrix: 1.4.8 — upgraded from ⚠️: expires_in must be a positive number
	if resp.ExpiresIn <= 0 {
		t.Errorf("expires_in: got %d, want positive number", resp.ExpiresIn)
	}

	// Matrix: 15.1 — upgraded from ⚠️: token.issued audit event recorded
	events, err := setup.auditSvc.Query(context.Background(), output.AuditFilter{
		Action: string(audit.ActionTokenIssued),
		Limit:  10,
	})
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 token.issued audit event, got %d", len(events))
	}
	// Matrix: 15.9 — upgraded from ⚠️: audit record includes client_id
	if events[0].ClientID != c.ID {
		t.Errorf("audit client_id: got %q, want %q", events[0].ClientID, c.ID)
	}
	// Matrix: 15.10 — upgraded from ⚠️: audit record includes user_id
	if events[0].ActorID != "user-42" {
		t.Errorf("audit actor_id: got %q, want %q", events[0].ActorID, "user-42")
	}
}

// TestToken_ExchangeCode_LinksFamilyToSession proves the code→family link is
// written on the happy path. Everything the code-reuse revocation path does
// on a replay depends on it.
func TestToken_ExchangeCode_LinksFamilyToSession(t *testing.T) {
	setup := newTokenTestSetup(t)
	ctx := context.Background()
	c, sess, code, verifier := setup.createSessionWithCode(t, true)

	if _, err := setup.tokenSvc.ExchangeCode(ctx, input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	}); err != nil {
		t.Fatalf("exchange: %v", err)
	}

	fam, err := setup.h.Stores.Token.GetFamilyByAuthSessionID(ctx, sess.ID)
	if err != nil {
		t.Fatalf("no family linked to session %s: %v", sess.ID, err)
	}
	if fam.AuthSessionID != sess.ID {
		t.Errorf("auth_session_id: got %q, want %q", fam.AuthSessionID, sess.ID)
	}
}

func TestToken_ExchangeCode_JWTTypHeader(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	resp, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	// Parse the raw JWT to check typ header.
	parsed, err := jwt.ParseSigned(resp.AccessToken, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	typ, _ := parsed.Headers[0].ExtraHeaders[jose.HeaderType].(string)
	if typ != "at+jwt" {
		t.Errorf("typ header: got %q, want %q", typ, "at+jwt")
	}
}

func TestToken_ExchangeCode_PKCEMismatch(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, _ := setup.createSessionWithCode(t, true)

	_, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: crypto.GenerateVerifier(), // wrong verifier
	})
	if !errors.Is(err, domain.ErrInvalidPKCE) {
		t.Errorf("expected ErrInvalidPKCE, got: %v", err)
	}
}

// TestToken_ExchangeCode_FailedPKCEBurnsCode locks down the deliberate
// consume-before-validate ordering documented at step 6.5 in exchangeCode
// (internal/services/token.go): the code is spent at step 1, so a refused
// PKCE check must NOT leave it redeemable. If this test ever fails, an
// attacker can brute-force the verifier against a live code.
func TestToken_ExchangeCode_FailedPKCEBurnsCode(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	// Wrong verifier: refused at step 6, but the code already burned at step 1.
	_, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: crypto.GenerateVerifier(),
	})
	if !errors.Is(err, domain.ErrInvalidPKCE) {
		t.Fatalf("first exchange: got %v, want ErrInvalidPKCE", err)
	}

	// Retry with the CORRECT verifier: must still be refused as consumed.
	_, err = setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if !errors.Is(err, domain.ErrCodeConsumed) {
		t.Fatalf("retry after failed PKCE: got %v, want ErrCodeConsumed — "+
			"consume-before-validate is deliberate; a failed PKCE check must still "+
			"spend the code or the verifier becomes brute-forceable", err)
	}
}

func TestToken_ExchangeCode_CodeReplay(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	// First exchange — should succeed.
	_, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("first exchange: %v", err)
	}

	// Second exchange — code replay.
	_, err = setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if !errors.Is(err, domain.ErrCodeConsumed) {
		t.Errorf("expected ErrCodeConsumed, got: %v", err)
	}
}

func TestToken_ExchangeCode_WrongClientID(t *testing.T) {
	setup := newTokenTestSetup(t)
	_, _, code, verifier := setup.createSessionWithCode(t, true)

	_, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     "wrong-client",
		CodeVerifier: verifier,
	})
	if !errors.Is(err, domain.ErrInvalidClient) {
		t.Errorf("expected ErrInvalidClient, got: %v", err)
	}
}

func TestToken_ExchangeCode_WrongRedirectURI(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	_, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://evil.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if !errors.Is(err, domain.ErrInvalidGrant) {
		t.Errorf("expected ErrInvalidGrant, got: %v", err)
	}
}

func TestToken_ExchangeCode_ExpiredSession(t *testing.T) {
	setup := newTokenTestSetup(t)
	ctx := context.Background()
	now := time.Now().UTC()

	c := &client.Client{
		ID:                      crypto.GenerateClientID(),
		Name:                    "Expired Test",
		RedirectURIs:            []string{"https://app.example.com/callback"},
		GrantTypes:              []string{"authorization_code"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "none",
		Status:                  client.StatusActive,
		RegistrationSource:      client.SourceDCR,
		IssuedAt:                now,
		UpdatedAt:               now,
	}
	if err := setup.h.Stores.Client.Create(ctx, c); err != nil {
		t.Fatalf("create client: %v", err)
	}

	verifier := crypto.GenerateVerifier()
	challenge := crypto.ComputeS256Challenge(verifier)
	code := crypto.GenerateAuthCode()
	codeHash := crypto.HashSHA256(code)

	sess := &session.AuthSession{
		ID:                  crypto.GenerateRandomString(16),
		ClientID:            c.ID,
		UserID:              "user-42",
		RedirectURI:         "https://app.example.com/callback",
		Scope:               "tools/query",
		Resource:            "https://mcp.example.com",
		CodeHash:            codeHash,
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		ExpiresAt:           now.Add(-1 * time.Hour), // already expired
		CreatedAt:           now.Add(-2 * time.Hour),
	}
	if err := setup.h.Stores.Session.Create(ctx, sess); err != nil {
		t.Fatalf("create session: %v", err)
	}

	_, err := setup.tokenSvc.ExchangeCode(ctx, input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if !errors.Is(err, domain.ErrInvalidGrant) {
		t.Errorf("expected ErrInvalidGrant for expired session, got: %v", err)
	}
}

func TestToken_ExchangeCode_ConfidentialClient_ValidSecret(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, false)

	// Get the plaintext secret from the client we created.
	// createSessionWithCode returns the client with SecretHash set.
	// We need to create with a known secret.
	ctx := context.Background()
	now := time.Now().UTC()

	// Create confidential client with known secret.
	secret := "test-secret-value"
	hash, _ := crypto.HashBcrypt(secret)
	confClient := &client.Client{
		ID:                      crypto.GenerateClientID(),
		Name:                    "Confidential",
		RedirectURIs:            []string{"https://app.example.com/callback"},
		GrantTypes:              []string{"authorization_code"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "client_secret_basic",
		SecretHash:              hash,
		Status:                  client.StatusActive,
		RegistrationSource:      client.SourceDCR,
		IssuedAt:                now,
		UpdatedAt:               now,
	}
	if err := setup.h.Stores.Client.Create(ctx, confClient); err != nil {
		t.Fatalf("create: %v", err)
	}

	// Create session for this client.
	newVerifier := crypto.GenerateVerifier()
	newChallenge := crypto.ComputeS256Challenge(newVerifier)
	newCode := crypto.GenerateAuthCode()
	newCodeHash := crypto.HashSHA256(newCode)
	sess := &session.AuthSession{
		ID:                  crypto.GenerateRandomString(16),
		ClientID:            confClient.ID,
		UserID:              "user-42",
		RedirectURI:         "https://app.example.com/callback",
		Scope:               "tools/query",
		Resource:            "https://mcp.example.com",
		CodeHash:            newCodeHash,
		CodeChallenge:       newChallenge,
		CodeChallengeMethod: "S256",
		ExpiresAt:           now.Add(session.AuthCodeTTL),
		CreatedAt:           now,
	}
	if err := setup.h.Stores.Session.Create(ctx, sess); err != nil {
		t.Fatalf("create session: %v", err)
	}

	resp, err := setup.tokenSvc.ExchangeCode(ctx, input.ExchangeCodeRequest{
		Code:         newCode,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     confClient.ID,
		ClientSecret: secret,
		CodeVerifier: newVerifier,
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if resp.AccessToken == "" {
		t.Error("access_token is empty")
	}

	// Clean up the unused session from createSessionWithCode.
	_ = c
	_ = code
	_ = verifier
}

func TestToken_ExchangeCode_ConfidentialClient_MissingSecret(t *testing.T) {
	setup := newTokenTestSetup(t)
	ctx := context.Background()
	now := time.Now().UTC()

	secret := "test-secret"
	hash, _ := crypto.HashBcrypt(secret)
	c := &client.Client{
		ID:                      crypto.GenerateClientID(),
		Name:                    "Missing Secret",
		RedirectURIs:            []string{"https://app.example.com/callback"},
		GrantTypes:              []string{"authorization_code"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "client_secret_basic",
		SecretHash:              hash,
		Status:                  client.StatusActive,
		RegistrationSource:      client.SourceDCR,
		IssuedAt:                now,
		UpdatedAt:               now,
	}
	if err := setup.h.Stores.Client.Create(ctx, c); err != nil {
		t.Fatalf("create: %v", err)
	}

	verifier := crypto.GenerateVerifier()
	challenge := crypto.ComputeS256Challenge(verifier)
	code := crypto.GenerateAuthCode()
	codeHash := crypto.HashSHA256(code)
	sess := &session.AuthSession{
		ID:                  crypto.GenerateRandomString(16),
		ClientID:            c.ID,
		UserID:              "user-42",
		RedirectURI:         "https://app.example.com/callback",
		Scope:               "tools/query",
		Resource:            "https://mcp.example.com",
		CodeHash:            codeHash,
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		ExpiresAt:           now.Add(session.AuthCodeTTL),
		CreatedAt:           now,
	}
	if err := setup.h.Stores.Session.Create(ctx, sess); err != nil {
		t.Fatalf("create session: %v", err)
	}

	_, err := setup.tokenSvc.ExchangeCode(ctx, input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		ClientSecret: "", // missing
		CodeVerifier: verifier,
	})
	if !errors.Is(err, domain.ErrInvalidClient) {
		t.Errorf("expected ErrInvalidClient, got: %v", err)
	}
}

func TestToken_ExchangeCode_ConfidentialClient_WrongSecret(t *testing.T) {
	setup := newTokenTestSetup(t)
	ctx := context.Background()
	now := time.Now().UTC()

	secret := "correct-secret"
	hash, _ := crypto.HashBcrypt(secret)
	c := &client.Client{
		ID:                      crypto.GenerateClientID(),
		Name:                    "Wrong Secret",
		RedirectURIs:            []string{"https://app.example.com/callback"},
		GrantTypes:              []string{"authorization_code"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "client_secret_basic",
		SecretHash:              hash,
		Status:                  client.StatusActive,
		RegistrationSource:      client.SourceDCR,
		IssuedAt:                now,
		UpdatedAt:               now,
	}
	if err := setup.h.Stores.Client.Create(ctx, c); err != nil {
		t.Fatalf("create: %v", err)
	}

	verifier := crypto.GenerateVerifier()
	challenge := crypto.ComputeS256Challenge(verifier)
	code := crypto.GenerateAuthCode()
	codeHash := crypto.HashSHA256(code)
	sess := &session.AuthSession{
		ID:                  crypto.GenerateRandomString(16),
		ClientID:            c.ID,
		UserID:              "user-42",
		RedirectURI:         "https://app.example.com/callback",
		Scope:               "tools/query",
		Resource:            "https://mcp.example.com",
		CodeHash:            codeHash,
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		ExpiresAt:           now.Add(session.AuthCodeTTL),
		CreatedAt:           now,
	}
	if err := setup.h.Stores.Session.Create(ctx, sess); err != nil {
		t.Fatalf("create session: %v", err)
	}

	_, err := setup.tokenSvc.ExchangeCode(ctx, input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		ClientSecret: "wrong-secret",
		CodeVerifier: verifier,
	})
	if !errors.Is(err, domain.ErrInvalidClient) {
		t.Errorf("expected ErrInvalidClient, got: %v", err)
	}
}

func TestToken_ExchangeCode_RefreshTokenCreated(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	resp, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	// Verify refresh token can be looked up by hash.
	rtHash := crypto.HashSHA256(resp.RefreshToken)
	rt, err := setup.h.Stores.Token.GetRefreshTokenByHash(context.Background(), rtHash)
	if err != nil {
		t.Fatalf("get refresh token: %v", err)
	}
	if rt.FamilyID == "" {
		t.Error("family_id is empty")
	}

	// Verify family exists.
	family, err := setup.h.Stores.Token.GetFamily(context.Background(), rt.FamilyID)
	if err != nil {
		t.Fatalf("get family: %v", err)
	}
	if family.ClientID != c.ID {
		t.Errorf("family client_id: got %q, want %q", family.ClientID, c.ID)
	}
	if family.UserID != "user-42" {
		t.Errorf("family user_id: got %q", family.UserID)
	}
	if family.Status != "active" {
		t.Errorf("family status: got %q", family.Status)
	}
}

// --- Refresh Token Tests ---

// exchangeForTokens is a helper that does a full code exchange and returns the token response.
func (s *tokenTestSetup) exchangeForTokens(t *testing.T, isPublic bool) (*input.TokenResponse, *client.Client, string) {
	t.Helper()
	c, _, code, verifier := s.createSessionWithCode(t, isPublic)

	var clientSecret string
	if !isPublic {
		// For confidential clients, we need to retrieve the secret.
		// createSessionWithCode creates with random secret - we need a known one.
		// This helper only supports public clients for simplicity.
		t.Fatal("exchangeForTokens only supports public clients; use exchangeForTokensConfidential for confidential")
	}

	resp, err := s.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		ClientSecret: clientSecret,
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	return resp, c, ""
}

// exchangeForTokensConfidential creates a confidential client, session, and exchanges for tokens.
func (s *tokenTestSetup) exchangeForTokensConfidential(t *testing.T) (*input.TokenResponse, *client.Client, string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()

	secret := "test-refresh-secret"
	hash, _ := crypto.HashBcrypt(secret)
	c := &client.Client{
		ID:                      crypto.GenerateClientID(),
		Name:                    "Refresh Conf Client",
		RedirectURIs:            []string{"https://app.example.com/callback"},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "client_secret_basic",
		SecretHash:              hash,
		Status:                  client.StatusActive,
		RegistrationSource:      client.SourceDCR,
		IssuedAt:                now,
		UpdatedAt:               now,
	}
	if err := s.h.Stores.Client.Create(ctx, c); err != nil {
		t.Fatalf("create client: %v", err)
	}

	verifier := crypto.GenerateVerifier()
	challenge := crypto.ComputeS256Challenge(verifier)
	code := crypto.GenerateAuthCode()
	codeHash := crypto.HashSHA256(code)

	sess := &session.AuthSession{
		ID:                  crypto.GenerateRandomString(16),
		ClientID:            c.ID,
		UserID:              "user-42",
		RedirectURI:         "https://app.example.com/callback",
		Scope:               "tools/query tools/create",
		Resource:            "https://mcp.example.com",
		State:               "state-123",
		CodeHash:            codeHash,
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		ExpiresAt:           now.Add(session.AuthCodeTTL),
		CreatedAt:           now,
	}
	if err := s.h.Stores.Session.Create(ctx, sess); err != nil {
		t.Fatalf("create session: %v", err)
	}

	resp, err := s.tokenSvc.ExchangeCode(ctx, input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		ClientSecret: secret,
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	return resp, c, secret
}

func TestRefresh_RotateSuccess(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)

	resp, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}

	if resp.AccessToken == "" {
		t.Error("new access_token is empty")
	}
	if resp.RefreshToken == "" {
		t.Error("new refresh_token is empty")
	}
	if resp.RefreshToken == initial.RefreshToken {
		t.Error("refresh_token was not rotated")
	}
	if resp.TokenType != "Bearer" {
		t.Errorf("token_type: got %q", resp.TokenType)
	}
	if resp.ExpiresIn != 900 {
		t.Errorf("expires_in: got %d, want 900", resp.ExpiresIn)
	}
	if resp.Scope != "tools/query" {
		t.Errorf("scope: got %q", resp.Scope)
	}

	// Matrix: 15.2 — upgraded from ⚠️: token.refreshed audit event recorded
	events, err := setup.auditSvc.Query(context.Background(), output.AuditFilter{
		Action: string(audit.ActionTokenRefreshed),
		Limit:  10,
	})
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if len(events) < 1 {
		t.Error("expected at least 1 token.refreshed audit event")
	}

	// Matrix: 1.5.10 — upgraded from ⚠️: jti must be unique across tokens
	jwks, err := setup.jwksSvc.BuildJWKS(context.Background())
	if err != nil {
		t.Fatalf("build jwks: %v", err)
	}
	claimsA, err := crypto.VerifyAccessToken(initial.AccessToken, jwks)
	if err != nil {
		t.Fatalf("verify initial: %v", err)
	}
	claimsB, err := crypto.VerifyAccessToken(resp.AccessToken, jwks)
	if err != nil {
		t.Fatalf("verify refreshed: %v", err)
	}
	if claimsA.JTI == claimsB.JTI {
		t.Error("jti must differ between tokens (uniqueness requirement)")
	}
}

func TestRefresh_OldTokenRejectedAfterRotation(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)

	// First refresh succeeds.
	_, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if err != nil {
		t.Fatalf("first refresh: %v", err)
	}

	// Reuse of old token → family revoked.
	_, err = setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if !errors.Is(err, domain.ErrFamilyRevoked) {
		t.Errorf("expected ErrFamilyRevoked, got: %v", err)
	}
}

func TestRefresh_ReuseDetection_FamilyKilled(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)

	// Rotate once.
	rotated, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if err != nil {
		t.Fatalf("first refresh: %v", err)
	}

	// Reuse old token → family revoked.
	_, err = setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if !errors.Is(err, domain.ErrFamilyRevoked) {
		t.Fatalf("expected ErrFamilyRevoked on reuse, got: %v", err)
	}

	// Now even the new rotated token should fail because family is revoked.
	_, err = setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: rotated.RefreshToken,
		ClientID:     c.ID,
	})
	if !errors.Is(err, domain.ErrFamilyRevoked) {
		t.Errorf("expected ErrFamilyRevoked for new token after family kill, got: %v", err)
	}
}

func TestRefresh_ScopeNarrowingAccepted(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, secret := setup.exchangeForTokensConfidential(t)

	resp, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
		ClientSecret: secret,
		Scope:        "tools/query", // narrower than "tools/query tools/create"
	})
	if err != nil {
		t.Fatalf("refresh with narrowed scope: %v", err)
	}
	if resp.Scope != "tools/query" {
		t.Errorf("scope: got %q, want %q", resp.Scope, "tools/query")
	}
}

func TestRefresh_ScopeWideningRejected(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)

	_, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
		Scope:        "tools/query tools/admin", // "tools/admin" not in original scope
	})
	if !errors.Is(err, domain.ErrInvalidScope) {
		t.Errorf("expected ErrInvalidScope, got: %v", err)
	}
}

// narrowClientCeiling rewrites the client's scope ceiling in the store, the
// way PATCH /admin/clients/{id} does, after the family was already issued.
func (s *tokenTestSetup) narrowClientCeiling(t *testing.T, c *client.Client, ceiling string) {
	t.Helper()
	// Re-read first: the client row is optimistically locked, and the
	// caller's copy may be behind after an earlier update.
	current, err := s.h.Stores.Client.GetByID(context.Background(), c.ID)
	if err != nil {
		t.Fatalf("get client: %v", err)
	}
	current.Scope = ceiling
	current.UpdatedAt = time.Now().UTC()
	if err := s.h.Stores.Client.Update(context.Background(), current); err != nil {
		t.Fatalf("update client ceiling: %v", err)
	}
	*c = *current
}

// The family was granted "tools/query tools/create". The operator then
// narrows the client to "tools/query". A refresh that names no scope comes
// back narrowed to what remains, and the family carries on.
func TestRefresh_CeilingNarrowedAfterGrant_OmittedScopeIsNarrowed(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, secret := setup.exchangeForTokensConfidential(t)
	setup.narrowClientCeiling(t, c, "tools/query")

	resp, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
		ClientSecret: secret,
	})
	if err != nil {
		t.Fatalf("refresh under a narrowed ceiling: %v", err)
	}
	if resp.Scope != "tools/query" {
		t.Errorf("scope: got %q, want %q (the current ceiling, not the frozen family scope)", resp.Scope, "tools/query")
	}

	// The rotated token stays narrowed: the ceiling is read on every refresh,
	// not carried forward from the first narrowing.
	again, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: resp.RefreshToken,
		ClientID:     c.ID,
		ClientSecret: secret,
	})
	if err != nil {
		t.Fatalf("second refresh: %v", err)
	}
	if again.Scope != "tools/query" {
		t.Errorf("rotated scope: got %q, want %q", again.Scope, "tools/query")
	}
}

// Same narrowing, but the client asks for the scope it used to have. That is
// refused the way /oauth/authorize would refuse it, with the ceiling named,
// and the refresh token is not spent by the refusal.
func TestRefresh_CeilingNarrowedAfterGrant_ExplicitScopeOutsideCeilingRefused(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, secret := setup.exchangeForTokensConfidential(t)
	setup.narrowClientCeiling(t, c, "tools/query")

	_, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
		ClientSecret: secret,
		Scope:        "tools/query tools/create", // inside the family, outside the ceiling
	})
	if !errors.Is(err, domain.ErrInvalidScope) {
		t.Fatalf("expected ErrInvalidScope, got: %v", err)
	}
	if !strings.Contains(err.Error(), "registered scopes") {
		t.Errorf("error should name the ceiling as the reason, got: %v", err)
	}

	// Refused before the consume: the same token still refreshes within bounds.
	resp, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
		ClientSecret: secret,
		Scope:        "tools/query",
	})
	if err != nil {
		t.Fatalf("refresh within the ceiling after a refused request: %v", err)
	}
	if resp.Scope != "tools/query" {
		t.Errorf("scope: got %q, want %q", resp.Scope, "tools/query")
	}
}

// A ceiling that no longer overlaps the family at all refuses the refresh
// rather than minting a token with no scope.
func TestRefresh_CeilingNarrowedToNothingInCommon_Refused(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)
	setup.narrowClientCeiling(t, c, "tools/admin")

	_, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if !errors.Is(err, domain.ErrInvalidScope) {
		t.Fatalf("expected ErrInvalidScope, got: %v", err)
	}
}

// An empty ceiling is the v0.2.x deprecation window on this path too: it
// does not bound, so a client that has none keeps its family's scope.
func TestRefresh_EmptyCeiling_FamilyScopeUnchanged(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, secret := setup.exchangeForTokensConfidential(t)
	if c.Scope != "" {
		t.Fatalf("fixture client should have no ceiling, has %q", c.Scope)
	}

	resp, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
		ClientSecret: secret,
	})
	if err != nil {
		t.Fatalf("refresh with no ceiling: %v", err)
	}
	if resp.Scope != "tools/query tools/create" {
		t.Errorf("scope: got %q, want the family scope %q", resp.Scope, "tools/query tools/create")
	}
}

// A widening request is still refused by the family (RFC 6749 §6), and the
// refusal no longer spends the token: it was moved ahead of the consume.
func TestRefresh_ScopeWideningRejected_DoesNotConsumeToken(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)

	_, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
		Scope:        "tools/query tools/admin",
	})
	if !errors.Is(err, domain.ErrInvalidScope) {
		t.Fatalf("expected ErrInvalidScope, got: %v", err)
	}
	if _, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	}); err != nil {
		t.Fatalf("token should be unspent after a refused scope, refresh failed: %v", err)
	}
}

// A ceiling widened after the grant does not widen what the family was
// consented for: an omitted scope returns the family scope, an explicit
// request beyond the family is refused by the family even though the
// ceiling would allow it.
func TestRefresh_CeilingWidenedAfterGrant_FamilyStillBounds(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, secret := setup.exchangeForTokensConfidential(t)
	setup.narrowClientCeiling(t, c, "tools/query tools/create tools/admin")

	resp, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken, ClientID: c.ID, ClientSecret: secret,
	})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if resp.Scope != "tools/query tools/create" {
		t.Errorf("scope = %q, want the family scope, not the wider ceiling", resp.Scope)
	}

	_, err = setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: resp.RefreshToken, ClientID: c.ID, ClientSecret: secret,
		Scope: "tools/query tools/create tools/admin", // inside the ceiling, outside the family
	})
	if !errors.Is(err, domain.ErrInvalidScope) {
		t.Fatalf("want ErrInvalidScope from the family bound, got %v", err)
	}
}

// Narrowing is not sticky: a ceiling restored to cover the family gives
// the family scope back on the next refresh. The consent recorded on the
// family is what the user approved; the ceiling only cuts it.
func TestRefresh_CeilingNarrowedThenRestored_FamilyScopeReturns(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, secret := setup.exchangeForTokensConfidential(t)

	setup.narrowClientCeiling(t, c, "tools/query")
	narrowed, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken, ClientID: c.ID, ClientSecret: secret,
	})
	if err != nil || narrowed.Scope != "tools/query" {
		t.Fatalf("narrowed refresh: scope=%q err=%v", narrowed.Scope, err)
	}

	setup.narrowClientCeiling(t, c, "tools/query tools/create")
	restored, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: narrowed.RefreshToken, ClientID: c.ID, ClientSecret: secret,
	})
	if err != nil {
		t.Fatalf("restored refresh: %v", err)
	}
	if restored.Scope != "tools/query tools/create" {
		t.Errorf("scope = %q, want the family scope back once the ceiling covers it", restored.Scope)
	}
}

// The ceiling is read from the client as it stands at refresh time: a
// client that is suspended or deleted is refused regardless of scope.
func TestRefresh_ClientDeletedAfterGrant_Refused(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, secret := setup.exchangeForTokensConfidential(t)
	if err := setup.h.Stores.Client.Delete(context.Background(), c.ID); err != nil {
		t.Fatalf("delete client: %v", err)
	}
	_, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken, ClientID: c.ID, ClientSecret: secret,
	})
	if err == nil {
		t.Fatal("refresh for a deleted client succeeded")
	}
}

// Scope strings are sets: duplicates and order in the request do not
// change the outcome or the response.
func TestRefresh_RequestedScopeIsASet(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, secret := setup.exchangeForTokensConfidential(t)
	setup.narrowClientCeiling(t, c, "tools/create tools/query")

	resp, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken, ClientID: c.ID, ClientSecret: secret,
		Scope: "tools/create  tools/query tools/create",
	})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	got := strings.Fields(resp.Scope)
	sort.Strings(got)
	if strings.Join(got, " ") != "tools/create tools/query" {
		t.Errorf("scope = %q, want the two scopes once", resp.Scope)
	}
}

func TestRefresh_ExpiredToken(t *testing.T) {
	setup := newTokenTestSetup(t)
	ctx := context.Background()

	// Exchange for tokens first.
	initial, c, _ := setup.exchangeForTokens(t, true)

	// Directly expire the refresh token in the store.
	rtHash := crypto.HashSHA256(initial.RefreshToken)
	rt, err := setup.h.Stores.Token.GetRefreshTokenByHash(ctx, rtHash)
	if err != nil {
		t.Fatalf("get rt: %v", err)
	}

	// Create a new refresh token with expired time in the same family.
	expiredRT := &token.RefreshToken{
		ID:        crypto.GenerateRandomString(16),
		FamilyID:  rt.FamilyID,
		TokenHash: crypto.HashSHA256("expired-token-plain"),
		ExpiresAt: time.Now().UTC().Add(-1 * time.Hour), // already expired
		CreatedAt: time.Now().UTC().Add(-2 * time.Hour),
	}
	if err := setup.h.Stores.Token.CreateRefreshToken(ctx, expiredRT); err != nil {
		t.Fatalf("create expired rt: %v", err)
	}

	_, err = setup.tokenSvc.RefreshToken(ctx, input.RefreshTokenRequest{
		RefreshToken: "expired-token-plain",
		ClientID:     c.ID,
	})
	if !errors.Is(err, domain.ErrInvalidGrant) {
		t.Errorf("expected ErrInvalidGrant for expired token, got: %v", err)
	}
}

func TestRefresh_ConfidentialClientSecretRequired(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokensConfidential(t)

	// Try to refresh without providing the secret.
	_, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
		ClientSecret: "", // missing
	})
	if !errors.Is(err, domain.ErrInvalidClient) {
		t.Errorf("expected ErrInvalidClient, got: %v", err)
	}
}

func TestRefresh_WrongClientID(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, _, _ := setup.exchangeForTokens(t, true)

	_, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     "wrong-client-id",
	})
	if !errors.Is(err, domain.ErrInvalidClient) {
		t.Errorf("expected ErrInvalidClient, got: %v", err)
	}
}

// Matrix: 1.3.8 — resource binding: token aud must match authorize-time resource
func TestToken_ExchangeCode_ResourceBinding(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	// The session was created with Resource: "https://mcp.example.com".
	// Exchange the code and verify the token aud is bound to that resource.
	resp, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	jwks, err := setup.jwksSvc.BuildJWKS(context.Background())
	if err != nil {
		t.Fatalf("build jwks: %v", err)
	}
	claims, err := crypto.VerifyAccessToken(resp.AccessToken, jwks)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}

	// aud MUST be the resource from the authorization request.
	if len(claims.Audience) != 1 || claims.Audience[0] != "https://mcp.example.com" {
		t.Errorf("aud: got %v, want [https://mcp.example.com]", claims.Audience)
	}

	// Note: ExchangeCodeRequest does not accept a resource parameter.
	// The server always binds the token to the session resource, preventing
	// an attacker from changing the audience at exchange time.
}

// Matrix: 5.7 — refresh must preserve resource binding
func TestRefresh_PreservesResourceBinding(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)

	// Verify original token aud.
	jwks, err := setup.jwksSvc.BuildJWKS(context.Background())
	if err != nil {
		t.Fatalf("build jwks: %v", err)
	}
	origClaims, err := crypto.VerifyAccessToken(initial.AccessToken, jwks)
	if err != nil {
		t.Fatalf("verify original: %v", err)
	}
	if len(origClaims.Audience) != 1 || origClaims.Audience[0] != "https://mcp.example.com" {
		t.Fatalf("original aud: got %v", origClaims.Audience)
	}

	// Refresh.
	refreshed, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}

	// Verify refreshed token has the same aud.
	refreshClaims, err := crypto.VerifyAccessToken(refreshed.AccessToken, jwks)
	if err != nil {
		t.Fatalf("verify refreshed: %v", err)
	}
	if len(refreshClaims.Audience) != 1 || refreshClaims.Audience[0] != origClaims.Audience[0] {
		t.Errorf("refreshed aud: got %v, want %v", refreshClaims.Audience, origClaims.Audience)
	}
}

// Matrix: 1.2.5 — missing code_verifier at exchange must be rejected
func TestToken_ExchangeCode_MissingVerifier(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, _ := setup.createSessionWithCode(t, true)

	// Exchange with empty code_verifier (not wrong — completely missing).
	_, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: "", // intentionally empty
	})
	if !errors.Is(err, domain.ErrInvalidPKCE) {
		t.Errorf("expected ErrInvalidPKCE, got: %v", err)
	}
}

// Matrix: 15.8 — refresh token reuse must be logged in audit
func TestRefresh_ReuseDetection_AuditEvent(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)

	// Rotate once — consume the original token.
	_, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if err != nil {
		t.Fatalf("first refresh: %v", err)
	}

	// Reuse the old token → triggers reuse detection and family revocation.
	_, err = setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if !errors.Is(err, domain.ErrFamilyRevoked) {
		t.Fatalf("expected ErrFamilyRevoked, got: %v", err)
	}

	// Verify audit event for family revocation with reuse_detection detail.
	events, err := setup.auditSvc.Query(context.Background(), output.AuditFilter{
		Action: string(audit.ActionFamilyRevoked),
		Limit:  10,
	})
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if len(events) < 1 {
		t.Fatal("expected at least 1 family.revoked audit event after reuse detection")
	}

	found := false
	for _, e := range events {
		if strings.Contains(e.Detail, "reuse_detection") {
			found = true
			break
		}
	}
	if !found {
		t.Error("audit event should contain 'reuse_detection' in detail")
	}
}

// Matrix: 15.11 — audit records must include trace_id when tracing is active
func TestAudit_TraceIDInRecords(t *testing.T) {
	stores := testdata.SetupTestStores(t)

	// Use a real SDK TracerProvider to generate actual trace IDs.
	tp := sdktrace.NewTracerProvider()
	defer tp.Shutdown(context.Background())
	realTracer := tp.Tracer("test")

	// Start from a noop Provider and swap in the real tracer.
	obs := observability.NewNoop()
	obs.Tracer = realTracer

	auditSvc := services.NewAuditService(stores.Audit, obs)

	// Start a real span so the context carries a valid trace ID.
	ctx, span := realTracer.Start(context.Background(), "test-operation")
	expectedTraceID := span.SpanContext().TraceID().String()
	defer span.End()

	if expectedTraceID == "" || expectedTraceID == "00000000000000000000000000000000" {
		t.Fatal("SDK tracer should generate a non-zero trace ID")
	}

	// Record an audit event through the service — it should extract trace_id from ctx.
	auditSvc.Record(ctx, audit.NewEvent(audit.ActionTokenIssued, "user-trace", "client-trace", "", "trace test"))

	// Query the event back.
	events, err := auditSvc.Query(context.Background(), output.AuditFilter{
		Action: string(audit.ActionTokenIssued),
		Limit:  10,
	})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(events) < 1 {
		t.Fatal("expected at least 1 audit event")
	}

	if events[0].TraceID == "" {
		t.Error("trace_id should be present in audit record when tracing is active")
	}
	if events[0].TraceID != expectedTraceID {
		t.Errorf("trace_id: got %q, want %q", events[0].TraceID, expectedTraceID)
	}
}

// Matrix: 5.5 — new refresh token gets fresh expiry (not the original's expiry)
func TestRefresh_NewTokenHasFreshExpiry(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)

	// Look up the original refresh token in the store to get its ExpiresAt.
	originalHash := crypto.HashSHA256(initial.RefreshToken)
	originalRT, err := setup.h.Stores.Token.GetRefreshTokenByHash(context.Background(), originalHash)
	if err != nil {
		t.Fatalf("get original refresh token: %v", err)
	}
	originalExpiry := originalRT.ExpiresAt

	// Wait briefly so the new token's CreatedAt/ExpiresAt differ from the original.
	time.Sleep(50 * time.Millisecond)

	// Refresh the token.
	resp, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}

	// Look up the new refresh token to check its expiry.
	newHash := crypto.HashSHA256(resp.RefreshToken)
	newRT, err := setup.h.Stores.Token.GetRefreshTokenByHash(context.Background(), newHash)
	if err != nil {
		t.Fatalf("get new refresh token: %v", err)
	}

	// The new token's ExpiresAt must be strictly after the original's.
	// This proves the server sets a fresh expiry from now, not from the original.
	if !newRT.ExpiresAt.After(originalExpiry) {
		t.Errorf("new refresh token expiry (%v) should be after original (%v)",
			newRT.ExpiresAt, originalExpiry)
	}
}

// Matrix: 5.9 — refresh token generation tracking
// The system uses family-based reuse detection: any reuse of a consumed token
// kills the entire family. There is no per-token generation counter.
// This test documents the behavior by doing sequential refreshes and verifying
// that each produces a distinct new token (monotonic chain), and that reuse of
// any prior token revokes the family.
func TestRefresh_FamilyBasedReuseDetection_ChainedRefreshes(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)

	// Chain 3 sequential refreshes.
	tokens := []string{initial.RefreshToken}
	current := initial.RefreshToken
	for i := 0; i < 3; i++ {
		resp, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
			RefreshToken: current,
			ClientID:     c.ID,
		})
		if err != nil {
			t.Fatalf("refresh %d: %v", i+1, err)
		}
		if resp.RefreshToken == current {
			t.Errorf("refresh %d: token was not rotated", i+1)
		}
		tokens = append(tokens, resp.RefreshToken)
		current = resp.RefreshToken
	}

	// All 4 tokens (initial + 3 refreshes) must be distinct.
	seen := make(map[string]bool)
	for _, tok := range tokens {
		if seen[tok] {
			t.Error("duplicate refresh token in chain")
		}
		seen[tok] = true
	}

	// Reuse of any consumed token (e.g., the initial) must fail (family revoked).
	_, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if err == nil {
		t.Error("reusing initial token after chain should fail (family revocation)")
	}
	if !errors.Is(err, domain.ErrFamilyRevoked) {
		t.Errorf("expected ErrFamilyRevoked, got: %v", err)
	}
}

// Matrix: 18.11 — Suspended client rejected at token exchange
func TestToken_ExchangeCode_SuspendedClient_Rejected(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	// Suspend the client after creating the session.
	c.Suspend()
	if err := setup.h.Stores.Client.Update(context.Background(), c); err != nil {
		t.Fatalf("suspend client: %v", err)
	}

	_, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if err == nil {
		t.Fatal("exchange with suspended client should fail")
	}
	if !errors.Is(err, domain.ErrClientSuspended) {
		t.Errorf("expected ErrClientSuspended, got: %v", err)
	}
}

// Matrix: 18.12 — Suspended client rejected at refresh
func TestRefresh_SuspendedClient_Rejected(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)

	// Suspend the client after obtaining tokens.
	c.Suspend()
	if err := setup.h.Stores.Client.Update(context.Background(), c); err != nil {
		t.Fatalf("suspend client: %v", err)
	}

	_, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if err == nil {
		t.Fatal("refresh with suspended client should fail")
	}
	if !errors.Is(err, domain.ErrClientSuspended) {
		t.Errorf("expected ErrClientSuspended, got: %v", err)
	}
}

func TestRefresh_DisabledUser_Rejected(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)

	// Disable user-42 after obtaining tokens.
	u, err := setup.h.Stores.User.GetByID(context.Background(), "user-42")
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if err := u.Disable(); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	if err := setup.h.Stores.User.Update(context.Background(), u); err != nil {
		t.Fatalf("update user: %v", err)
	}

	_, err = setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if err == nil {
		t.Fatal("refresh with disabled user should fail")
	}
	if !errors.Is(err, domain.ErrInvalidGrant) {
		t.Errorf("expected ErrInvalidGrant, got: %v", err)
	}
}

// Matrix: 18.13 — JWT access token includes nbf claim
func TestToken_ExchangeCode_JWTHasNbfClaim(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	resp, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	jwks, err := setup.jwksSvc.BuildJWKS(context.Background())
	if err != nil {
		t.Fatalf("build jwks: %v", err)
	}

	claims, err := crypto.VerifyAccessToken(resp.AccessToken, jwks)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}

	if claims.NotBefore == 0 {
		t.Error("nbf claim should be present and non-zero")
	}
	if claims.NotBefore > claims.IssuedAt {
		t.Errorf("nbf (%d) should be <= iat (%d)", claims.NotBefore, claims.IssuedAt)
	}
}

// newTokenTestSetupWithResources creates a token test setup with resource configuration.
func newTokenTestSetupWithResources(t *testing.T, resources []services.ResourceInfo) *tokenTestSetup {
	t.Helper()
	stores := testdata.SetupTestStores(t)
	obs := testObs()

	// Create the test user referenced by createSessionWithCode (UserID: "user-42").
	now := time.Now().UTC()
	testUser := &user.User{
		ID:        "user-42",
		Email:     "user42@example.com",
		Role:      user.RoleUser,
		Status:    user.StatusActive,
		Provider:  user.ProviderLocal,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := stores.User.Create(context.Background(), testUser); err != nil {
		t.Fatalf("create test user: %v", err)
	}

	dir := t.TempDir()
	ks, err := keyfile.New(dir, obs)
	if err != nil {
		t.Fatalf("keyfile: %v", err)
	}

	jwksSvc := services.NewJWKSService(ks, nil, "ES256", obs)
	auditSvc := services.NewAuditService(stores.Audit, obs)

	cfg := static.NewTokenConfigProvider(output.TokenConfig{
		AccessTokenExpiry:  15 * time.Minute,
		RefreshTokenExpiry: 24 * time.Hour,
	})

	mintIssuer := services.NewMintIssuer(jwksSvc, stores.Issuance, staticIssuerForTest("https://auth.example.com"), obs)

	tokenSvc := services.NewTokenService(
		stores.Session, stores.Token, stores.Client, stores.User,
		jwksSvc, mintIssuer, cfg, obs, auditSvc,
		stores.Revocation, services.NewStaticResourceLister(resources),
	)

	return &tokenTestSetup{
		tokenSvc: tokenSvc,
		jwksSvc:  jwksSvc,
		auditSvc: auditSvc,
		h:        &testdata.TestHelper{Stores: stores},
		obs:      obs,
	}
}

// Inc 71 retired may_act emission and the TestExchangeCode_*MayAct* tests went
// with it. Exchange authorization is Resource.Policy.Exchange.AllowedClientIDs
// and Policy.Runtime.ClientIDs; the claim itself is no longer issued or read.

// ============================================================================
// Refresh-token ordering adversarial tests (ADV6) — 2026-05-18 audit MEDIUM.
//
// Pre-fix order in RefreshToken:
//   1. Lookup
//   2. Check expiry
//   3. CONSUME (atomic; revokes the family on reuse)
//   4. Get family
//   5. Check client_id == family.ClientID
//   6. Authenticate client (secret)
//
// Problems:
//   (a) For a confidential client, anyone holding the refresh token without
//       the client secret can burn it — DoS the legitimate next refresh.
//   (b) Reuse detection runs before authentication: an attacker holding any
//       captured rotated-out token can revoke the entire family without ever
//       proving they are the client.
//
// These tests assert the post-condition: after a failed auth attempt, the
// refresh token must still be consumable by the legitimate caller, AND the
// family must remain Active.
// ============================================================================

// wrongClientSecret_RefreshSurvives is the headline ADV6 assertion: a failed
// authentication must NOT mutate refresh state. Previously the call returned
// ErrInvalidClient only AFTER the refresh row had been marked consumed.
func TestRefresh_WrongClientSecret_RefreshTokenSurvives(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, secret := setup.exchangeForTokensConfidential(t)

	// Snapshot family for later compare.
	rtHash := crypto.HashSHA256(initial.RefreshToken)
	rt0, err := setup.h.Stores.Token.GetRefreshTokenByHash(context.Background(), rtHash)
	if err != nil {
		t.Fatalf("pre lookup: %v", err)
	}
	family0, err := setup.h.Stores.Token.GetFamily(context.Background(), rt0.FamilyID)
	if err != nil {
		t.Fatalf("pre family: %v", err)
	}
	if !family0.IsActive() {
		t.Fatalf("precondition: family must be active, got %q", family0.Status)
	}

	// Attacker presents a wrong secret with the right client and refresh.
	_, err = setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
		ClientSecret: "totally-wrong-" + secret,
	})
	if !errors.Is(err, domain.ErrInvalidClient) {
		t.Fatalf("expected ErrInvalidClient, got: %v", err)
	}

	// Side-effect 1: family is still active.
	family1, err := setup.h.Stores.Token.GetFamily(context.Background(), rt0.FamilyID)
	if err != nil {
		t.Fatalf("post family: %v", err)
	}
	if !family1.IsActive() {
		t.Errorf("family revoked by failed-auth attempt: status=%q", family1.Status)
	}

	// Side-effect 2: the refresh token is still usable by the legitimate
	// client. This is the load-bearing assertion — pre-fix this fails because
	// the token was already consumed.
	resp, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
		ClientSecret: secret,
	})
	if err != nil {
		t.Fatalf("legitimate refresh after failed auth: %v", err)
	}
	if resp.RefreshToken == "" {
		t.Error("legitimate refresh returned no new refresh_token")
	}
}

// Wrong client_id on a public client: an unauthenticated caller knowing the
// refresh token must not be able to burn it by pointing at a different client.
func TestRefresh_WrongClientID_RefreshTokenSurvives(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)

	rtHash := crypto.HashSHA256(initial.RefreshToken)
	rt0, err := setup.h.Stores.Token.GetRefreshTokenByHash(context.Background(), rtHash)
	if err != nil {
		t.Fatalf("pre lookup: %v", err)
	}

	_, err = setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     "definitely-not-" + c.ID,
	})
	if err == nil {
		t.Fatal("wrong client_id must be rejected")
	}

	// Family active.
	family1, err := setup.h.Stores.Token.GetFamily(context.Background(), rt0.FamilyID)
	if err != nil {
		t.Fatalf("post family: %v", err)
	}
	if !family1.IsActive() {
		t.Errorf("family revoked by wrong-client_id attempt: status=%q", family1.Status)
	}

	// Refresh token still consumable by legitimate client.
	if _, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	}); err != nil {
		t.Fatalf("legitimate refresh after wrong-client_id attempt: %v", err)
	}
}

// Empty client_id: same threat — should be rejected without burning anything.
func TestRefresh_EmptyClientID_RefreshTokenSurvives(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)

	rtHash := crypto.HashSHA256(initial.RefreshToken)
	rt0, _ := setup.h.Stores.Token.GetRefreshTokenByHash(context.Background(), rtHash)

	_, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     "",
	})
	if err == nil {
		t.Fatal("empty client_id must be rejected")
	}

	family, _ := setup.h.Stores.Token.GetFamily(context.Background(), rt0.FamilyID)
	if !family.IsActive() {
		t.Errorf("family revoked by empty-client_id attempt: status=%q", family.Status)
	}
	if _, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	}); err != nil {
		t.Fatalf("legitimate refresh after empty-client_id attempt: %v", err)
	}
}

// Reuse detection must STILL fire when the legitimate client presents a
// rotated-out refresh token. This is the regression guard so the fix does not
// over-correct and turn reuse detection into a no-op.
func TestRefresh_AuthenticatedReuse_RevokesFamily(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, secret := setup.exchangeForTokensConfidential(t)

	// First legitimate refresh — rotates the token.
	resp1, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
		ClientSecret: secret,
	})
	if err != nil {
		t.Fatalf("first refresh: %v", err)
	}

	// Replay the (now rotated-out) original token with VALID credentials.
	// Pre-fix and post-fix both treat this as reuse → revoke family.
	_, err = setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
		ClientSecret: secret,
	})
	if err == nil {
		t.Fatal("reuse of authenticated rotated-out refresh must error")
	}

	// Family is revoked.
	rtHash := crypto.HashSHA256(resp1.RefreshToken)
	rt1, _ := setup.h.Stores.Token.GetRefreshTokenByHash(context.Background(), rtHash)
	if rt1 == nil {
		t.Fatal("rotated refresh missing after reuse")
	}
	family, _ := setup.h.Stores.Token.GetFamily(context.Background(), rt1.FamilyID)
	if family.IsActive() {
		t.Errorf("family must be revoked after authenticated reuse, got status=%q", family.Status)
	}
}

// Unauthenticated replay of a rotated-out token (the worst pre-fix case):
// holding any stale refresh token + the right client_id should NOT be enough
// to nuke the family. The legitimate refresh chain must remain usable.
//
// Note: this is the most aggressive interpretation of the fix. If we adopt
// a weaker reorder (auth-before-consume but reuse-detection still pre-auth),
// this test will require the legitimate chain to absorb a revocation —
// adjust then. Currently the audit's spec is "fetch family, authenticate
// client, THEN consume", which makes this test pass.
func TestRefresh_UnauthenticatedReuse_DoesNotRevokeFamily(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, secret := setup.exchangeForTokensConfidential(t)

	// Rotate once with valid creds so `initial` becomes a rotated-out token.
	rotated, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
		ClientSecret: secret,
	})
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}

	// Snapshot family pre-attack.
	rtHash := crypto.HashSHA256(rotated.RefreshToken)
	rt1, _ := setup.h.Stores.Token.GetRefreshTokenByHash(context.Background(), rtHash)

	// Attacker replays the rotated-out token with WRONG secret.
	_, err = setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
		ClientSecret: "wrong-" + secret,
	})
	if !errors.Is(err, domain.ErrInvalidClient) {
		t.Fatalf("expected ErrInvalidClient, got: %v", err)
	}

	// Family must still be active — unauthenticated callers cannot revoke.
	family, _ := setup.h.Stores.Token.GetFamily(context.Background(), rt1.FamilyID)
	if !family.IsActive() {
		t.Errorf("family revoked by unauthenticated reuse attempt: status=%q", family.Status)
	}
}

func TestToken_ExchangeCode_DisabledUser_Rejected(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	ctx := context.Background()
	u, err := setup.h.Stores.User.GetByID(ctx, "user-42")
	if err != nil {
		t.Fatalf("get test user: %v", err)
	}
	if disableErr := u.Disable(); disableErr != nil {
		t.Fatalf("disable: %v", disableErr)
	}
	if updateErr := setup.h.Stores.User.Update(ctx, u); updateErr != nil {
		t.Fatalf("update user: %v", updateErr)
	}

	resp, err := setup.tokenSvc.ExchangeCode(ctx, input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if !errors.Is(err, domain.ErrInvalidGrant) {
		t.Fatalf("err = %v, want ErrInvalidGrant — a disabled subject must not be issued a token", err)
	}
	if resp != nil {
		t.Fatalf("resp = %+v, want nil", resp)
	}
}

func TestToken_ExchangeCode_ActiveUser_StillSucceeds(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	resp, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if resp == nil || resp.AccessToken == "" {
		t.Fatal("expected an access token for an active user")
	}
}

// failingUserStore forces GetByID to fail with err. Every other method
// delegates to the embedded store, so a test can break exactly one call
// without stubbing the whole interface.
type failingUserStore struct {
	output.UserStore
	err error
}

func (s failingUserStore) GetByID(context.Context, string) (*user.User, error) {
	return nil, s.err
}

// toggleUserStore fails GetByID while *failNow is true and delegates to the
// embedded store otherwise. Mirrors toggleTokenConfigProvider so one service
// can fail a call and succeed on the next, which is what proving "the failed
// attempt did not burn the token" requires.
type toggleUserStore struct {
	output.UserStore
	failNow *bool
	err     error
}

func (s toggleUserStore) GetByID(ctx context.Context, id string) (*user.User, error) {
	if *s.failNow {
		return nil, s.err
	}
	return s.UserStore.GetByID(ctx, id)
}

// contractBreakingUserStore returns (nil, nil) from GetByID — no user and no
// error — which output.UserStore does not permit. It exists so the callers'
// `u == nil` guards are reachable from the suite: without it those guards are
// dead code that could be deleted with every test still green, and the next
// simplification that collapses them turns an alternative store's misbehaviour
// into a nil dereference on the token endpoint.
type contractBreakingUserStore struct {
	output.UserStore
}

func (s contractBreakingUserStore) GetByID(context.Context, string) (*user.User, error) {
	return nil, nil
}

// tokenSvcWithUserStore rebuilds this setup's TokenService with us swapped in
// for the user store. One construction site, so a test that substitutes a
// store still exercises the same wiring as every other test in the file — a
// hand-copied constructor drifts from the real one and can pass while the
// production path breaks.
func (s *tokenTestSetup) tokenSvcWithUserStore(us output.UserStore) *services.TokenService {
	return services.NewTokenService(
		s.h.Stores.Session, s.h.Stores.Token, s.h.Stores.Client, us,
		s.jwksSvc,
		services.NewMintIssuer(s.jwksSvc, s.h.Stores.Issuance,
			staticIssuerForTest("https://auth.example.com"), testObs()),
		static.NewTokenConfigProvider(output.TokenConfig{
			AccessTokenExpiry:  15 * time.Minute,
			RefreshTokenExpiry: 24 * time.Hour,
		}),
		testObs(), s.auditSvc, s.h.Stores.Revocation,
		services.NewStaticResourceLister(nil),
	)
}

// disableTestUser flips the shared "user-42" fixture to disabled.
func (s *tokenTestSetup) disableTestUser(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	u, err := s.h.Stores.User.GetByID(ctx, "user-42")
	if err != nil {
		t.Fatalf("get test user: %v", err)
	}
	if disableErr := u.Disable(); disableErr != nil {
		t.Fatalf("disable: %v", disableErr)
	}
	if updateErr := s.h.Stores.User.Update(ctx, u); updateErr != nil {
		t.Fatalf("update user: %v", updateErr)
	}
}

func TestToken_ExchangeCode_NilUserStore_SkipsSubjectCheck(t *testing.T) {
	// The s.users != nil guard is not decoration: tests and alternative
	// wirings construct a TokenService without a user store, and the exchange
	// must keep working there rather than panicking.
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)
	setup.disableTestUser(t)

	resp, err := setup.tokenSvcWithUserStore(nil).ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("ExchangeCode with nil UserStore: %v", err)
	}
	if resp == nil || resp.AccessToken == "" {
		t.Fatal("expected a token: with no user store there is no subject check to fail")
	}
}

func TestToken_ExchangeCode_TransientUserStoreError_IsServerErrorNotInvalidGrant(t *testing.T) {
	// A store outage is not a bad grant. Reporting it as invalid_grant blames
	// the caller for a server defect and tells a client its code was rejected
	// when it never got that far, so a 5xx is what it must be.
	//
	// The re-authorization happens either way — the code was consumed at step 1
	// and stays consumed, which the CHANGELOG says plainly. What the status buys
	// is retry semantics and an honest cause, not a saved login. Note this is
	// the opposite conclusion from refreshToken's arms, which all stay
	// invalid_grant precisely because that token is already spent and a 5xx
	// would invite the retry that revokes the family.
	wantErr := errors.New("user store unavailable")
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	svc := setup.tokenSvcWithUserStore(failingUserStore{
		UserStore: setup.h.Stores.User,
		err:       wantErr,
	})

	resp, err := svc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if err == nil {
		t.Fatal("expected an error when the user store is unreachable")
	}
	if errors.Is(err, domain.ErrInvalidGrant) {
		t.Fatalf("err = %v, must NOT be ErrInvalidGrant: a store outage is not a bad grant", err)
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want it to wrap %v so the handler maps it to a 5xx", err, wantErr)
	}
	if resp != nil {
		t.Fatalf("resp = %+v, want nil", resp)
	}
}

func TestToken_ExchangeCode_UserNotFound_IsInvalidGrant(t *testing.T) {
	// The counterpart to the test above: a definitive "no such user" IS a bad
	// grant and must stay a 400, not get swept into the server-fault branch.
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	svc := setup.tokenSvcWithUserStore(failingUserStore{
		UserStore: setup.h.Stores.User,
		err:       domain.ErrUserNotFound,
	})

	resp, err := svc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if !errors.Is(err, domain.ErrInvalidGrant) {
		t.Fatalf("err = %v, want ErrInvalidGrant for a missing subject", err)
	}
	if resp != nil {
		t.Fatalf("resp = %+v, want nil", resp)
	}
}

// A store answering with neither user nor error decided nothing about the
// account, so it is a server fault rather than a denial — the same answer the
// caller gets when the store is unreachable, and the same one cachedUserStore
// produces by converting the nil to ErrStoreReturnedNoUser. The wrapped and
// unwrapped paths have to agree; telling a client its grant was invalid would
// blame the caller for a defect in the deployment, with no operator signal.
//
// Reaching the assertion at all is the other half: without the u == nil guard
// the call panics inside IsActive and never returns.
func TestToken_ExchangeCode_StoreReturnsNilUser_IsServerFaultNotInvalidGrant(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	svc := setup.tokenSvcWithUserStore(contractBreakingUserStore{UserStore: setup.h.Stores.User})

	resp, err := svc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if errors.Is(err, domain.ErrInvalidGrant) {
		t.Fatalf("err = %v, must NOT be ErrInvalidGrant: a broken store is not a bad grant", err)
	}
	if !errors.Is(err, domain.ErrStoreReturnedNoUser) {
		t.Fatalf("err = %v, want it to wrap ErrStoreReturnedNoUser so the handler maps it to a 5xx", err)
	}
	if resp != nil {
		t.Fatalf("resp = %+v, want nil", resp)
	}
}

// A replayed refresh token is a theft signal regardless of the subject's status.
//
// These two pass trivially against the current ordering: the consume runs
// before the subject check, so reuse detection fires before anything can
// return early. They are kept as a guard on that ordering, not as coverage of
// it — move the subject check above the consume without adding a pre-check and
// both fail, because the replay would stop at invalid_grant with the family
// still active and no audit row, metric or warning emitted. That reordering is
// a tracked decision, and these are what stop it from silently taking reuse
// detection with it.
func TestRefresh_ReuseDetection_FiresWhenSubjectIsDisabled(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, secret := setup.exchangeForTokensConfidential(t)

	// Legitimate refresh — rotates the initial token, family stays active.
	if _, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
		ClientSecret: secret,
	}); err != nil {
		t.Fatalf("first refresh: %v", err)
	}

	setup.disableTestUser(t)

	// Replay the rotated-out token. The subject is disabled, so the subject
	// check would deny with invalid_grant — but the token is spent, and that
	// takes precedence.
	_, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
		ClientSecret: secret,
	})
	if errors.Is(err, domain.ErrInvalidGrant) {
		t.Fatal("replay of a spent token reported as invalid_grant: reuse detection did not fire")
	}
	if !errors.Is(err, domain.ErrFamilyRevoked) {
		t.Fatalf("err = %v, want ErrFamilyRevoked", err)
	}

	rt, err := setup.h.Stores.Token.GetRefreshTokenByHash(context.Background(),
		crypto.HashSHA256(initial.RefreshToken))
	if err != nil {
		t.Fatalf("read replayed token: %v", err)
	}
	family, err := setup.h.Stores.Token.GetFamily(context.Background(), rt.FamilyID)
	if err != nil {
		t.Fatalf("get family: %v", err)
	}
	if family.IsActive() {
		t.Errorf("family status = %q, want revoked — the theft was detected but not acted on", family.Status)
	}
}

// Same property on the other early-return path: a store outage must not blind
// reuse detection either. The theft is a fact about the token, and the token
// row was already read before the user store was ever consulted.
func TestRefresh_ReuseDetection_FiresWhileUserStoreIsDown(t *testing.T) {
	failNow := false
	wantErr := errors.New("user store unavailable")
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)

	svc := setup.tokenSvcWithUserStore(toggleUserStore{
		UserStore: setup.h.Stores.User,
		failNow:   &failNow,
		err:       wantErr,
	})

	if _, err := svc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	}); err != nil {
		t.Fatalf("first refresh: %v", err)
	}

	failNow = true
	_, err := svc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if errors.Is(err, wantErr) {
		t.Fatal("replay of a spent token surfaced as the store error: reuse detection did not fire")
	}
	if !errors.Is(err, domain.ErrFamilyRevoked) {
		t.Fatalf("err = %v, want ErrFamilyRevoked", err)
	}
}

// A store answering with neither user nor error breaks its contract. It is
// denied like any other unresolvable subject — the caller must not be able to
// tell the reasons apart — and reaching this assertion at all is the other half
// of the test: the collapsed condition this replaced evaluated u.IsActive()
// whenever userErr was nil, so a nil user panicked the token endpoint.
func TestToken_RefreshToken_StoreReturnsNilUser_DeniesWithoutPanicking(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)

	svc := setup.tokenSvcWithUserStore(contractBreakingUserStore{UserStore: setup.h.Stores.User})

	resp, err := svc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if !errors.Is(err, domain.ErrInvalidGrant) {
		t.Fatalf("err = %v, want ErrInvalidGrant", err)
	}
	if resp != nil {
		t.Fatalf("resp = %+v, want nil", resp)
	}
}

// The transient arm. A store outage is not a bad grant, but the refresh token
// was already consumed at step 3, so answering 5xx would invite a retry that
// presents a spent token and revokes the family. It therefore denies with the
// same invalid_grant as every other arm, and only the span says what happened.
// Splitting that apart means moving the check above the consume, which is a
// tracked decision rather than an omission here.
//
// So this pins the outcome — denied, not panicked, not a 5xx — and not the arm:
// with every arm returning the same error, only the span tells them apart, and
// spans are not observable from here (testObs is a noop provider). Deleting the
// arm would fall through to the u == nil arm and this would still pass.
func TestToken_RefreshToken_TransientStoreError_IsInvalidGrant(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)

	svc := setup.tokenSvcWithUserStore(failingUserStore{
		UserStore: setup.h.Stores.User,
		err:       errors.New("user store unavailable"),
	})

	resp, err := svc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if !errors.Is(err, domain.ErrInvalidGrant) {
		t.Fatalf("err = %v, want ErrInvalidGrant", err)
	}
	if resp != nil {
		t.Fatalf("resp = %+v, want nil", resp)
	}
}

// storage.WithUserCache turns a store's (nil, nil) into ErrStoreReturnedNoUser,
// so production never reaches the u == nil arm — the error does. Both grants
// grew a matching arm so the span names the defect instead of reporting a
// lookup failure. The span is not observable from here; what these pin is that
// routing it to its own arm did not change what the caller sees.
func TestToken_SubjectCheck_StoreReturnedNoUserError_AnswersLikeTheNilUser(t *testing.T) {
	t.Run("exchange is a server fault", func(t *testing.T) {
		setup := newTokenTestSetup(t)
		c, _, code, verifier := setup.createSessionWithCode(t, true)

		svc := setup.tokenSvcWithUserStore(failingUserStore{
			UserStore: setup.h.Stores.User,
			err:       domain.ErrStoreReturnedNoUser,
		})

		_, err := svc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
			Code:         code,
			RedirectURI:  "https://app.example.com/callback",
			ClientID:     c.ID,
			CodeVerifier: verifier,
		})
		if errors.Is(err, domain.ErrInvalidGrant) {
			t.Fatalf("err = %v, must not be ErrInvalidGrant: a broken store decided nothing "+
				"about the account, so it is a server fault", err)
		}
		if !errors.Is(err, domain.ErrStoreReturnedNoUser) {
			t.Fatalf("err = %v, want it to wrap ErrStoreReturnedNoUser", err)
		}
	})

	t.Run("refresh stays invalid_grant", func(t *testing.T) {
		setup := newTokenTestSetup(t)
		initial, c, _ := setup.exchangeForTokens(t, true)

		svc := setup.tokenSvcWithUserStore(failingUserStore{
			UserStore: setup.h.Stores.User,
			err:       domain.ErrStoreReturnedNoUser,
		})

		_, err := svc.RefreshToken(context.Background(), input.RefreshTokenRequest{
			RefreshToken: initial.RefreshToken,
			ClientID:     c.ID,
		})
		if !errors.Is(err, domain.ErrInvalidGrant) {
			t.Fatalf("err = %v, want ErrInvalidGrant — the refresh grant answers every "+
				"subject-check outcome the same way on the wire", err)
		}
	})
}

func TestToken_RefreshToken_UserNotFound_IsInvalidGrant(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)

	svc := setup.tokenSvcWithUserStore(failingUserStore{
		UserStore: setup.h.Stores.User,
		err:       domain.ErrUserNotFound,
	})

	resp, err := svc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if !errors.Is(err, domain.ErrInvalidGrant) {
		t.Fatalf("err = %v, want ErrInvalidGrant for a missing subject", err)
	}
	if resp != nil {
		t.Fatalf("resp = %+v, want nil", resp)
	}
}

// ---------------------------------------------------------------------------
// RFC 8707 §2.2 — a resource named at the token endpoint must be one the grant
// covers. Before this was enforced the parameter was read from the form and
// then dropped: the audience came from the session, so a client that asked for
// a different resource got a token for the one it had authorized and no error.
// It found out at the resource server, as a 401 naming nothing.
// ---------------------------------------------------------------------------

// The session these helpers build carries Resource "https://mcp.example.com".
const testSessionResource = "https://mcp.example.com"

func TestToken_ExchangeCode_ResourceOmitted_Succeeds(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	// Omitting the parameter is permitted; the grant's own resource applies.
	if _, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	}); err != nil {
		t.Fatalf("exchange without a resource parameter: %v", err)
	}
}

func TestToken_ExchangeCode_ResourceMatchesGrant_Succeeds(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	if _, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
		Resource:     testSessionResource,
	}); err != nil {
		t.Fatalf("exchange naming the authorized resource: %v", err)
	}
}

// MCP-CORE-031 asks implementations to accept a scheme and host that differ
// only in case. Refusing that would turn an interoperability SHOULD into a
// hard failure for a client that upper-cased its own hostname.
func TestToken_ExchangeCode_ResourceCaseVariation_Succeeds(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	if _, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
		Resource:     "HTTPS://MCP.EXAMPLE.COM",
	}); err != nil {
		t.Fatalf("exchange naming the authorized resource in a different case: %v", err)
	}
}

// The path is compared byte for byte, so a trailing slash is a different
// resource. docs/reference/compliance.md says exactly that — "trailing slashes
// matter" — and until this gate existed the claim was not true of the wire.
func TestToken_ExchangeCode_ResourceTrailingSlash_Refused(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	_, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
		Resource:     testSessionResource + "/",
	})
	if !errors.Is(err, domain.ErrInvalidTarget) {
		t.Fatalf("err = %v, want ErrInvalidTarget", err)
	}
}

func TestToken_ExchangeCode_UnauthorizedResource_Refused(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)

	_, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
		Resource:     "https://not-registered.example/mcp",
	})
	if !errors.Is(err, domain.ErrInvalidTarget) {
		t.Fatalf("err = %v, want ErrInvalidTarget", err)
	}
}

// The refresh path checks before the consume, so a refused resource costs the
// client the request but not its refresh token. Asserted by refreshing again
// with the same token and expecting it to still work.
func TestRefresh_UnauthorizedResource_RefusedWithoutConsumingToken(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)

	_, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
		Resource:     "https://not-registered.example/mcp",
	})
	if !errors.Is(err, domain.ErrInvalidTarget) {
		t.Fatalf("err = %v, want ErrInvalidTarget", err)
	}

	if _, retryErr := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	}); retryErr != nil {
		t.Fatalf("the refused request consumed the refresh token: %v", retryErr)
	}
}

// The resource check must sit behind PKCE, for the same reason the
// subject-active check does: its refusal is observable, so a caller who has not
// proved it holds the code must not be able to read which resources exist or
// which one this grant was authorized for. A wrong verifier has to fail as a
// PKCE error, never as invalid_target — otherwise the two responses form a
// resource-enumeration oracle usable by anyone holding a code but no secret.
func TestToken_ExchangeCode_BadResourceIsNotAnOracleWithoutPKCE(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, _ := setup.createSessionWithCode(t, true)

	_, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: "wrong-verifier",
		Resource:     "https://not-registered.example/mcp",
	})
	if errors.Is(err, domain.ErrInvalidTarget) {
		t.Fatal("a caller with a wrong PKCE verifier learned the resource was unauthorized; " +
			"the resource check must run behind PKCE")
	}
	if !errors.Is(err, domain.ErrInvalidPKCE) {
		t.Fatalf("err = %v, want ErrInvalidPKCE", err)
	}
}

// Same rule for a caller presenting someone else's client_id: the client_id
// mismatch must be what refuses it, not the resource.
func TestToken_ExchangeCode_BadResourceIsNotAnOracleForAnotherClient(t *testing.T) {
	setup := newTokenTestSetup(t)
	_, _, code, verifier := setup.createSessionWithCode(t, true)

	_, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     "some-other-client",
		CodeVerifier: verifier,
		Resource:     "https://not-registered.example/mcp",
	})
	if errors.Is(err, domain.ErrInvalidTarget) {
		t.Fatal("a caller using another client's id learned the resource was unauthorized")
	}
	if !errors.Is(err, domain.ErrInvalidClient) {
		t.Fatalf("err = %v, want ErrInvalidClient", err)
	}
}

// promoteToAgent flips the client to is_agent=true — the only configuration
// AgentIdentityService keys off — and wires the agent-identity service onto
// the token service under test.
func promoteToAgent(t *testing.T, setup *tokenTestSetup, c *client.Client) {
	t.Helper()
	ctx := context.Background()
	c.IsAgent = true
	if err := setup.h.Stores.Client.Update(ctx, c); err != nil {
		t.Fatalf("update client to is_agent: %v", err)
	}
	// Share the fixture's provider so an instrument swapped onto
	// setup.obs.Metrics is the one this service records through.
	setup.tokenSvc.WithAgentIdentity(
		services.NewAgentIdentityService(setup.h.Stores.Client, setup.obs),
	)
}

func verifyAccessTokenClaims(t *testing.T, setup *tokenTestSetup, accessToken string) *crypto.AccessTokenClaims {
	t.Helper()
	jwks, err := setup.jwksSvc.BuildJWKS(context.Background())
	if err != nil {
		t.Fatalf("build jwks: %v", err)
	}
	claims, err := crypto.VerifyAccessToken(accessToken, jwks)
	if err != nil {
		t.Fatalf("verify jwt: %v", err)
	}
	return claims
}

// TestToken_ExchangeCode_AgentClient_EmitsAgentID pins the agent-claim
// contract on the authorization_code grant: a token issued to a client
// registered with is_agent=true must carry agent_id.
//
// This is the first hop of a user-consented agent flow, and
// docs/concepts/delegation-and-agent-chains.md documents agent_id as
// available on agent tokens without scoping it to a subset of grants.
func TestToken_ExchangeCode_AgentClient_EmitsAgentID(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)
	promoteToAgent(t, setup, c)

	resp, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	claims := verifyAccessTokenClaims(t, setup, resp.AccessToken)
	if claims.AgentID != c.ID {
		t.Errorf("agent_id: got %q, want %q", claims.AgentID, c.ID)
	}
	// No RFC 8693 'act' chain exists on a first-hop authorization_code
	// token, so agent_chain stays empty — the same shape client_credentials
	// already emits for a hop-1 agent token.
	if len(claims.AgentChain) != 0 {
		t.Errorf("agent_chain: got %v, want empty", claims.AgentChain)
	}
}

// TestToken_Refresh_AgentClient_EmitsAgentID pins the same contract across
// rotation: a refreshed access token must not silently drop agent_id.
func TestToken_Refresh_AgentClient_EmitsAgentID(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)
	promoteToAgent(t, setup, c)

	ctx := context.Background()
	first, err := setup.tokenSvc.ExchangeCode(ctx, input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if first.RefreshToken == "" {
		t.Fatal("refresh_token is empty")
	}

	refreshed, err := setup.tokenSvc.RefreshToken(ctx, input.RefreshTokenRequest{
		RefreshToken: first.RefreshToken,
		ClientID:     c.ID,
	})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}

	claims := verifyAccessTokenClaims(t, setup, refreshed.AccessToken)
	if claims.AgentID != c.ID {
		t.Errorf("agent_id after refresh: got %q, want %q", claims.AgentID, c.ID)
	}
}

// TestToken_ExchangeCode_ConfidentialAgentClient_EmitsAgentID covers the
// confidential branch of authenticateClient, which is the branch that
// returns the loaded client the agent claims are now resolved from.
func TestToken_ExchangeCode_ConfidentialAgentClient_EmitsAgentID(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, false)

	// createSessionWithCode does not hand back the plaintext secret, so
	// stamp a known one. It rides along on promoteToAgent's single Update —
	// the client store uses optimistic locking, so a second write against
	// the same stale struct would conflict.
	const secret = "confidential-agent-secret"
	hash, _ := crypto.HashBcrypt(secret)
	c.SecretHash = hash
	promoteToAgent(t, setup, c)

	resp, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		ClientSecret: secret,
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	claims := verifyAccessTokenClaims(t, setup, resp.AccessToken)
	if claims.AgentID != c.ID {
		t.Errorf("agent_id: got %q, want %q", claims.AgentID, c.ID)
	}
}

// TestToken_ExchangeCode_NonAgentClient_OmitsAgentID guards the other side:
// wiring the agent-identity service must not stamp agent_id on ordinary
// clients.
func TestToken_ExchangeCode_NonAgentClient_OmitsAgentID(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)
	setup.tokenSvc.WithAgentIdentity(
		services.NewAgentIdentityService(setup.h.Stores.Client, setup.obs),
	)

	resp, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	claims := verifyAccessTokenClaims(t, setup, resp.AccessToken)
	if claims.AgentID != "" {
		t.Errorf("agent_id on non-agent client: got %q, want empty", claims.AgentID)
	}
}

// tokenMetricCollector wires a manual SDK reader to a real meter so a single
// counter becomes inspectable from this package. Mirrors the in-package
// collector used by the token-exchange observability tests; duplicated
// because that one lives in `package services` and this suite is external.
type tokenMetricCollector struct {
	reader *sdkmetric.ManualReader
	meter  metric.Meter
}

func newTokenMetricCollector(t *testing.T) *tokenMetricCollector {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	return &tokenMetricCollector{reader: reader, meter: provider.Meter("token-agent-metric-test")}
}

func (c *tokenMetricCollector) counter(t *testing.T, name string) metric.Int64Counter {
	t.Helper()
	ctr, err := c.meter.Int64Counter(name)
	if err != nil {
		t.Fatalf("build counter %q: %v", name, err)
	}
	return ctr
}

// total sums every data point for the named instrument. Zero when the
// instrument never recorded.
func (c *tokenMetricCollector) total(t *testing.T, instrumentName string) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := c.reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("metric collect: %v", err)
	}
	var sum int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != instrumentName {
				continue
			}
			data, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("instrument %q: data shape %T, want metricdata.Sum[int64]", instrumentName, m.Data)
			}
			for _, dp := range data.DataPoints {
				sum += dp.Value
			}
		}
	}
	return sum
}

const agentTokensInstrument = "authplane_agent_tokens_issued_total"

// TestToken_AgentTokenMetric_CountedOnceOnIssuanceOnly pins the counting
// invariant at the grant level: authplane_agent_tokens_issued_total moves
// exactly once per token the grant actually hands back, and not at all for a
// request that resolves agent claims and then fails.
//
// The service-level test covers AgentIdentityService in isolation; nothing
// exercised TokenService, so deleting either recordAgentTokenIssued call site
// left the suite green. The negative case is the whole reason resolution was
// split from RecordIssued — claims are resolved before PKCE verification, so
// a bad verifier must not credit a token.
func TestToken_AgentTokenMetric_CountedOnceOnIssuanceOnly(t *testing.T) {
	t.Run("authorization_code counts once", func(t *testing.T) {
		setup := newTokenTestSetup(t)
		mc := newTokenMetricCollector(t)
		setup.obs.Metrics.AgentTokensIssued = mc.counter(t, agentTokensInstrument)
		c, _, code, verifier := setup.createSessionWithCode(t, true)
		promoteToAgent(t, setup, c)

		if _, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
			Code:         code,
			RedirectURI:  "https://app.example.com/callback",
			ClientID:     c.ID,
			CodeVerifier: verifier,
		}); err != nil {
			t.Fatalf("exchange: %v", err)
		}

		if got := mc.total(t, agentTokensInstrument); got != 1 {
			t.Errorf("%s = %d after one issuance, want 1", agentTokensInstrument, got)
		}
	})

	t.Run("failed PKCE does not count", func(t *testing.T) {
		setup := newTokenTestSetup(t)
		mc := newTokenMetricCollector(t)
		setup.obs.Metrics.AgentTokensIssued = mc.counter(t, agentTokensInstrument)
		c, _, code, _ := setup.createSessionWithCode(t, true)
		promoteToAgent(t, setup, c)

		// Agent claims resolve before PKCE verification; a wrong verifier
		// must still leave the counter untouched.
		if _, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
			Code:         code,
			RedirectURI:  "https://app.example.com/callback",
			ClientID:     c.ID,
			CodeVerifier: "wrong-verifier",
		}); err == nil {
			t.Fatal("expected PKCE failure")
		}

		if got := mc.total(t, agentTokensInstrument); got != 0 {
			t.Errorf("%s = %d after a rejected request, want 0", agentTokensInstrument, got)
		}
	})

	t.Run("refresh counts once per rotation", func(t *testing.T) {
		setup := newTokenTestSetup(t)
		mc := newTokenMetricCollector(t)
		setup.obs.Metrics.AgentTokensIssued = mc.counter(t, agentTokensInstrument)
		c, _, code, verifier := setup.createSessionWithCode(t, true)
		promoteToAgent(t, setup, c)

		first, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
			Code:         code,
			RedirectURI:  "https://app.example.com/callback",
			ClientID:     c.ID,
			CodeVerifier: verifier,
		})
		if err != nil {
			t.Fatalf("exchange: %v", err)
		}
		if _, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
			RefreshToken: first.RefreshToken,
			ClientID:     c.ID,
		}); err != nil {
			t.Fatalf("refresh: %v", err)
		}

		if got := mc.total(t, agentTokensInstrument); got != 2 {
			t.Errorf("%s = %d after issuance + rotation, want 2", agentTokensInstrument, got)
		}
	})

	t.Run("non-agent client never counts", func(t *testing.T) {
		setup := newTokenTestSetup(t)
		mc := newTokenMetricCollector(t)
		setup.obs.Metrics.AgentTokensIssued = mc.counter(t, agentTokensInstrument)
		c, _, code, verifier := setup.createSessionWithCode(t, true)
		setup.tokenSvc.WithAgentIdentity(
			services.NewAgentIdentityService(setup.h.Stores.Client, setup.obs),
		)

		if _, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
			Code:         code,
			RedirectURI:  "https://app.example.com/callback",
			ClientID:     c.ID,
			CodeVerifier: verifier,
		}); err != nil {
			t.Fatalf("exchange: %v", err)
		}

		if got := mc.total(t, agentTokensInstrument); got != 0 {
			t.Errorf("%s = %d for a non-agent client, want 0", agentTokensInstrument, got)
		}
	})
}

// revokeFamilyOnRecheck answers the first GetFamily (the lookup at the top
// of refreshToken) normally, and revokes the family just before answering
// the second (the post-mint re-check) — the shape of a consent revocation
// landing while the access token was being signed.
type revokeFamilyOnRecheck struct {
	output.TokenStore
	calls int
}

func (r *revokeFamilyOnRecheck) GetFamily(ctx context.Context, id string) (*token.Family, error) {
	r.calls++
	if r.calls == 2 {
		if _, err := r.TokenStore.RevokeFamily(ctx, id); err != nil {
			return nil, err
		}
	}
	return r.TokenStore.GetFamily(ctx, id)
}

// A refresh whose family is revoked between the consume and the post-mint
// re-check is refused, and the issuance row the mint wrote — for a token
// nobody receives — is revoked with it rather than left live in the log.
func TestRefresh_FamilyRevokedDuringMint_RefusedAndRowRevoked(t *testing.T) {
	stores := testdata.SetupTestStores(t)
	interposer := &revokeFamilyOnRecheck{TokenStore: stores.Token}
	setup := newTokenTestSetupWithOverrides(t, static.NewTokenConfigProvider(output.TokenConfig{
		AccessTokenExpiry:  15 * time.Minute,
		RefreshTokenExpiry: 24 * time.Hour,
	}), tokenTestOverrides{stores: stores, tokens: interposer})
	// The mint writes an issuance row only when the session's resource
	// resolves to a registered one.
	testdata.CreateMintResource(t, stores, "res-mcp", "mcp", "https://mcp.example.com")
	setup.tokenSvc.WithResourceRegistry(services.NewResourceRegistry(stores.Resource, stores.BrokerProvider, setup.obs))
	ctx := context.Background()

	initial, c, secret := setup.exchangeForTokensConfidential(t)
	initialJTI := parseClaims(t, initial.AccessToken)["jti"].(string)

	_, err := setup.tokenSvc.RefreshToken(ctx, input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken, ClientID: c.ID, ClientSecret: secret,
	})
	if !errors.Is(err, domain.ErrFamilyRevoked) {
		t.Fatalf("refresh with the family revoked mid-mint: got %v, want ErrFamilyRevoked", err)
	}
	if interposer.calls < 2 {
		t.Fatalf("test setup: the re-check never ran (GetFamily calls = %d)", interposer.calls)
	}

	rows, err := stores.Issuance.ListForUser(ctx, "user-42", time.Time{})
	if err != nil {
		t.Fatalf("list issuances: %v", err)
	}
	var sawRefreshRow bool
	for _, row := range rows {
		if row.JTI == initialJTI {
			continue // the first-hop token; its family is revoked but that is not what this test is about
		}
		sawRefreshRow = true
		if row.RevokedAt == nil {
			t.Errorf("issuance %s was minted by a refresh that was then refused, but is still live", row.JTI)
		}
	}
	if !sawRefreshRow {
		t.Fatal("the refused refresh wrote no issuance row; the test is not exercising the residue")
	}
}

// setClientGrantTypes rewrites a stored client's grant_types, standing in for
// an operator PATCH /admin/clients/{id}.
func (s *tokenTestSetup) setClientGrantTypes(t *testing.T, c *client.Client, grantTypes []string) {
	t.Helper()
	current, err := s.h.Stores.Client.GetByID(context.Background(), c.ID)
	if err != nil {
		t.Fatalf("get client: %v", err)
	}
	current.GrantTypes = grantTypes
	current.UpdatedAt = time.Now().UTC()
	if err := s.h.Stores.Client.Update(context.Background(), current); err != nil {
		t.Fatalf("update client grant_types: %v", err)
	}
	*c = *current
}

// A client registered for authorization_code alone gets an access token and
// no refresh token: grant_types (RFC 7591 §2) lists the grants the client may
// use at the token endpoint, and refresh_token is not among them.
func TestToken_ExchangeCode_RefreshGrantNotRegistered_NoRefreshToken(t *testing.T) {
	setup := newTokenTestSetup(t)
	c, _, code, verifier := setup.createSessionWithCode(t, true)
	setup.setClientGrantTypes(t, c, []string{"authorization_code"})

	resp, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if resp.AccessToken == "" {
		t.Error("access_token is empty")
	}
	if resp.RefreshToken != "" {
		t.Error("refresh_token issued to a client not registered for the refresh_token grant")
	}
}

// A refresh token presented by a client that is not (or no longer) registered
// for the refresh_token grant is refused with unauthorized_client (RFC 6749
// §5.2), and the refusal does not spend it: once the grant is restored the
// same token still rotates, so neither consumption nor reuse detection ran.
func TestRefresh_RefreshGrantNotRegistered_UnauthorizedClient_DoesNotConsume(t *testing.T) {
	setup := newTokenTestSetup(t)
	initial, c, _ := setup.exchangeForTokens(t, true)
	if initial.RefreshToken == "" {
		t.Fatal("precondition: a client registered for refresh_token gets a refresh token")
	}

	setup.setClientGrantTypes(t, c, []string{"authorization_code"})
	_, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if !errors.Is(err, domain.ErrUnauthorizedClient) {
		t.Fatalf("refresh without the grant: err = %v, want ErrUnauthorizedClient", err)
	}
	if domain.ErrorCode(err) != "unauthorized_client" {
		t.Errorf("error code = %q, want unauthorized_client", domain.ErrorCode(err))
	}

	setup.setClientGrantTypes(t, c, []string{"authorization_code", "refresh_token"})
	rotated, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: initial.RefreshToken,
		ClientID:     c.ID,
	})
	if err != nil {
		t.Fatalf("refresh after restoring the grant: %v (the refused request spent the token)", err)
	}
	if rotated.RefreshToken == "" {
		t.Error("rotation issued no refresh token")
	}
}

// --- Audit trail of admin changes (0.2.5 audit) ---

func auditCount(t *testing.T, store output.AuditStore, action audit.Action) int {
	t.Helper()
	events, err := store.Query(context.Background(), output.AuditFilter{Action: string(action), Limit: 100})
	if err != nil {
		t.Fatalf("query audit %s: %v", action, err)
	}
	return len(events)
}

// Reactivating a client and re-enabling a user undo a security action
// (suspend, disable) and used to leave no audit row, while the actions
// they undo did.
func TestAdmin_ReactivateAndEnable_AreAudited(t *testing.T) {
	base := newAdminTestSetup(t)
	ctx := context.Background()
	store := base.stores.Stores.Audit
	obs := observability.NewNoop()
	setup := &adminTestSetup{
		adminSvc: services.NewAdminService(
			base.stores.Stores.Client, base.stores.Stores.User, base.stores.Stores.Token, store,
			obs, services.NewAuditService(store, obs),
		),
		stores: base.stores,
	}

	c := setup.createTestClient(t)
	if err := setup.adminSvc.SuspendClient(ctx, c.ID); err != nil {
		t.Fatalf("suspend: %v", err)
	}
	if err := setup.adminSvc.ReactivateClient(ctx, c.ID); err != nil {
		t.Fatalf("reactivate: %v", err)
	}
	if n := auditCount(t, store, audit.ActionClientReactivated); n != 1 {
		t.Errorf("client.reactivated rows = %d, want 1", n)
	}

	u, err := setup.adminSvc.CreateUser(ctx, input.CreateUserRequest{Email: "audit-toggle@example.com", Password: "pass", Role: user.RoleUser})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := setup.adminSvc.DisableUser(ctx, u.ID); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if err := setup.adminSvc.EnableUser(ctx, u.ID); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if n := auditCount(t, store, audit.ActionUserEnabled); n != 1 {
		t.Errorf("user.enabled rows = %d, want 1", n)
	}
}

// Trusted IdPs, XAA policies and subject mappings decide who can mint tokens
// through the jwt-bearer grant. Every admin change to them must leave an
// audit row; none did.
func TestXAAAdminChanges_AreAudited(t *testing.T) {
	setup := newJWTBearerWithPolicySetup(t, "auto_map")
	ctx := context.Background()
	store := setup.h.Stores.Audit
	obs := observability.NewNoop()
	auditSvc := services.NewAuditService(store, obs)

	idpEntity, err := setup.h.Stores.IDP.GetByIssuer(ctx, idpIssuer)
	if err != nil {
		t.Fatalf("get idp: %v", err)
	}

	policySvc := services.NewXAAPolicyService(setup.h.Stores.XAAPolicy, setup.h.Stores.IDP, obs, auditSvc)
	p, err := policySvc.CreatePolicy(ctx, input.CreatePolicyRequest{Name: "audit-policy", IDPID: idpEntity.ID})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	disabled := false
	if _, err := policySvc.UpdatePolicy(ctx, p.ID, input.UpdatePolicyRequest{Enabled: &disabled}); err != nil {
		t.Fatalf("update policy: %v", err)
	}
	if err := policySvc.DeletePolicy(ctx, p.ID); err != nil {
		t.Fatalf("delete policy: %v", err)
	}

	mappingSvc := services.NewSubjectMappingService(setup.h.Stores.SubjectMapping, setup.h.Stores.IDP, setup.h.Stores.User, obs).WithAudit(auditSvc)
	m, err := mappingSvc.CreateMapping(ctx, input.CreateMappingRequest{IDPID: idpEntity.ID, IDPSubject: "audit@acme.com"})
	if err != nil {
		t.Fatalf("create mapping: %v", err)
	}
	if err := mappingSvc.DeleteMapping(ctx, m.ID); err != nil {
		t.Fatalf("delete mapping: %v", err)
	}

	for _, a := range []audit.Action{
		audit.ActionXAAPolicyCreated, audit.ActionXAAPolicyUpdated, audit.ActionXAAPolicyDeleted,
		audit.ActionXAAMappingCreated, audit.ActionXAAMappingDeleted,
	} {
		if n := auditCount(t, store, a); n != 1 {
			t.Errorf("%s rows = %d, want 1", a, n)
		}
	}
}
