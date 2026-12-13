//go:build integration

package services_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/authplane/authserver/internal/adapters/keyfile"
	"github.com/authplane/authserver/internal/adapters/static"
	"github.com/authplane/authserver/internal/crypto"
	"github.com/authplane/authserver/internal/domain"
	"github.com/authplane/authserver/internal/domain/client"
	"github.com/authplane/authserver/internal/domain/session"
	"github.com/authplane/authserver/internal/domain/user"
	"github.com/authplane/authserver/internal/ports/input"
	"github.com/authplane/authserver/internal/ports/output"
	"github.com/authplane/authserver/internal/services"
	"github.com/authplane/authserver/testdata"
)

// dpopTokenTestSetup extends tokenTestSetup with DPoP-enabled token service.
type dpopTokenTestSetup struct {
	tokenSvc *services.TokenService
	jwksSvc  *services.JWKSService
	h        *testdata.TestHelper
	dpopKey  *ecdsa.PrivateKey // client's DPoP key pair
}

func newDPoPTokenTestSetup(t *testing.T) *dpopTokenTestSetup {
	return newDPoPTokenTestSetupWithEnabled(t, true)
}

func newDPoPTokenTestSetupWithEnabled(t *testing.T, dpopEnabled bool) *dpopTokenTestSetup {
	t.Helper()
	stores := testdata.SetupTestStores(t)
	obs := testObs()

	// Create test user.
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
		stores.Revocation, nil,
	)

	// Wire DPoP on the token service. dpopEnabled mirrors a substitute provider
	// toggling DPoP per request; the OSS default always resolves Enabled=true.
	tokenSvc.WithDPoP(stores.DPoPNonce, static.NewDPoPConfigProvider(output.DPoPConfig{
		Enabled:       dpopEnabled,
		ProofLifetime: 60 * time.Second,
		RequireNonce:  false,
		NonceTTL:      60 * time.Second,
	}))

	// Generate a client DPoP key pair (ES256).
	dpopKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate dpop key: %v", err)
	}

	return &dpopTokenTestSetup{
		tokenSvc: tokenSvc,
		jwksSvc:  jwksSvc,
		h:        &testdata.TestHelper{Stores: stores},
		dpopKey:  dpopKey,
	}
}

// createSessionWithCode creates a client and auth session for DPoP testing.
func (s *dpopTokenTestSetup) createSessionWithCode(t *testing.T) (*client.Client, string, string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()

	c := &client.Client{
		ID:                      crypto.GenerateClientID(),
		Name:                    "DPoP Test Client",
		RedirectURIs:            []string{"https://app.example.com/callback"},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "none",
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

	return c, code, verifier
}

// createDPoPProof generates a valid DPoP proof JWT signed by the test key.
// Thin wrapper over the shared signing helper further down this file.
func (s *dpopTokenTestSetup) createDPoPProof(t *testing.T, method, uri string) string {
	t.Helper()
	return freshDPoPProof(t, s.dpopKey, method, uri)
}

// TestToken_ExchangeCode_WithDPoP_BindsJKT verifies that when a valid DPoP proof
// is presented during code exchange, the resulting access token is DPoP-bound
// with the correct cnf.jkt claim.
func TestToken_ExchangeCode_WithDPoP_BindsJKT(t *testing.T) {
	setup := newDPoPTokenTestSetup(t)
	c, code, verifier := setup.createSessionWithCode(t)

	proof := setup.createDPoPProof(t, "POST", "https://auth.example.com/oauth/token")

	resp, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
		DPoPProof:    proof,
		HTTPMethod:   "POST",
		HTTPURL:      "https://auth.example.com/oauth/token",
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	// Token type must be DPoP.
	if resp.TokenType != "DPoP" {
		t.Errorf("token_type: got %q, want DPoP", resp.TokenType)
	}

	// Verify JWT has cnf.jkt claim.
	jwks, err := setup.jwksSvc.BuildJWKS(context.Background())
	if err != nil {
		t.Fatalf("build jwks: %v", err)
	}

	claims, err := crypto.VerifyAccessToken(resp.AccessToken, jwks)
	if err != nil {
		t.Fatalf("verify jwt: %v", err)
	}

	if claims.Cnf == nil {
		t.Fatal("cnf claim missing from DPoP-bound token")
	}
	jkt, ok := claims.Cnf["jkt"].(string)
	if !ok || jkt == "" {
		t.Fatal("cnf.jkt is missing or empty")
	}

	// Verify JKT matches the client's DPoP key.
	expectedJKT, err := crypto.ComputeJKT(jose.JSONWebKey{Key: &setup.dpopKey.PublicKey})
	if err != nil {
		t.Fatalf("compute expected jkt: %v", err)
	}
	if jkt != expectedJKT {
		t.Errorf("jkt mismatch: got %q, want %q", jkt, expectedJKT)
	}
}

// TestToken_ExchangeCode_DPoPDisabled_IgnoresProof_StandardBearer verifies that
// when the resolved DPoP config reports Enabled=false, a presented DPoP proof is
// ignored and a standard Bearer token is issued (no cnf binding). The OSS default
// always resolves Enabled=true, so this exercises the substitute-provider path
// where DPoP is toggled off per request.
func TestToken_ExchangeCode_DPoPDisabled_IgnoresProof_StandardBearer(t *testing.T) {
	setup := newDPoPTokenTestSetupWithEnabled(t, false)
	c, code, verifier := setup.createSessionWithCode(t)

	proof := setup.createDPoPProof(t, "POST", "https://auth.example.com/oauth/token")

	resp, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
		DPoPProof:    proof,
		HTTPMethod:   "POST",
		HTTPURL:      "https://auth.example.com/oauth/token",
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	// DPoP disabled for this request → proof ignored → standard Bearer.
	if resp.TokenType != "Bearer" {
		t.Errorf("token_type: got %q, want Bearer (DPoP disabled)", resp.TokenType)
	}

	jwks, err := setup.jwksSvc.BuildJWKS(context.Background())
	if err != nil {
		t.Fatalf("build jwks: %v", err)
	}
	claims, err := crypto.VerifyAccessToken(resp.AccessToken, jwks)
	if err != nil {
		t.Fatalf("verify jwt: %v", err)
	}
	if claims.Cnf != nil {
		t.Error("cnf claim must be absent when DPoP is disabled for the request")
	}
}

// TestToken_ExchangeCode_InvalidDPoPProof_Returns400 verifies that an invalid
// DPoP proof causes the exchange to fail.
func TestToken_ExchangeCode_InvalidDPoPProof_Returns400(t *testing.T) {
	setup := newDPoPTokenTestSetup(t)
	c, code, verifier := setup.createSessionWithCode(t)

	_, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
		DPoPProof:    "not-a-valid-jwt",
		HTTPMethod:   "POST",
		HTTPURL:      "https://auth.example.com/oauth/token",
	})
	if err == nil {
		t.Fatal("expected error for invalid DPoP proof")
	}
	if !isDPoPError(err) {
		t.Errorf("expected DPoP error, got: %v", err)
	}
}

// A rejected DPoP proof spends the authorization code, so the retry RFC 9449 §8
// mandates for use_dpop_nonce finds the code already gone. Pinned deliberately:
// hoisting the validation above the consume was tried and reverted, because it
// put the proof verification behind no caller check at all.
func TestToken_ExchangeCode_RejectedDPoPProof_SpendsTheCode(t *testing.T) {
	setup := newDPoPTokenTestSetup(t)
	c, code, verifier := setup.createSessionWithCode(t)

	if _, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
		DPoPProof:    "not-a-valid-jwt",
		HTTPMethod:   "POST",
		HTTPURL:      "https://auth.example.com/oauth/token",
	}); !isDPoPError(err) {
		t.Fatalf("err = %v, want a DPoP error", err)
	}

	// The retry the protocol expects — with a proof the server accepts — finds
	// the code already spent.
	_, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
		DPoPProof:    setup.createDPoPProof(t, "POST", "https://auth.example.com/oauth/token"),
		HTTPMethod:   "POST",
		HTTPURL:      "https://auth.example.com/oauth/token",
	})
	if !errors.Is(err, domain.ErrCodeConsumed) {
		t.Fatalf("err = %v, want ErrCodeConsumed — if the retry now succeeds the validation "+
			"moved above the consume, which is only safe if it stays behind caller proof", err)
	}
}

// TestToken_ExchangeCode_NoDPoP_StandardBearer_NoChange verifies that the
// absence of a DPoP proof results in a standard Bearer token without cnf.
func TestToken_ExchangeCode_NoDPoP_StandardBearer_NoChange(t *testing.T) {
	setup := newDPoPTokenTestSetup(t)
	c, code, verifier := setup.createSessionWithCode(t)

	resp, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
		// No DPoP fields — standard flow.
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	if resp.TokenType != "Bearer" {
		t.Errorf("token_type: got %q, want Bearer", resp.TokenType)
	}

	// Verify JWT does NOT have cnf claim.
	jwks, err := setup.jwksSvc.BuildJWKS(context.Background())
	if err != nil {
		t.Fatalf("build jwks: %v", err)
	}

	claims, err := crypto.VerifyAccessToken(resp.AccessToken, jwks)
	if err != nil {
		t.Fatalf("verify jwt: %v", err)
	}

	if claims.Cnf != nil {
		t.Error("cnf claim should be absent for standard Bearer token")
	}
}

// TestToken_Refresh_DPoPProofRequired verifies that a DPoP proof can be
// provided during refresh to bind the new access token.
func TestToken_Refresh_DPoPProofRequired(t *testing.T) {
	setup := newDPoPTokenTestSetup(t)
	c, code, verifier := setup.createSessionWithCode(t)

	// First exchange — no DPoP (standard bearer).
	resp1, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	// Refresh with DPoP proof — new token should be DPoP-bound.
	proof := setup.createDPoPProof(t, "POST", "https://auth.example.com/oauth/token")

	resp2, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: resp1.RefreshToken,
		ClientID:     c.ID,
		DPoPProof:    proof,
		HTTPMethod:   "POST",
		HTTPURL:      "https://auth.example.com/oauth/token",
	})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}

	if resp2.TokenType != "DPoP" {
		t.Errorf("token_type after refresh: got %q, want DPoP", resp2.TokenType)
	}

	// Verify JWT has cnf.jkt.
	jwks, err := setup.jwksSvc.BuildJWKS(context.Background())
	if err != nil {
		t.Fatalf("build jwks: %v", err)
	}

	claims, err := crypto.VerifyAccessToken(resp2.AccessToken, jwks)
	if err != nil {
		t.Fatalf("verify jwt: %v", err)
	}

	if claims.Cnf == nil {
		t.Fatal("cnf claim missing from DPoP-bound refreshed token")
	}
	jkt, ok := claims.Cnf["jkt"].(string)
	if !ok || jkt == "" {
		t.Fatal("cnf.jkt is missing or empty in refreshed token")
	}
}

// TestIntrospect_DPoPBoundToken_ReturnsCNFJKT verifies that introspection
// of a DPoP-bound token returns the cnf.jkt claim and token_type=DPoP.
func TestIntrospect_DPoPBoundToken_ReturnsCNFJKT(t *testing.T) {
	stores := testdata.SetupTestStores(t)
	obs := testObs()

	// Create signing key pair.
	kp, err := crypto.GenerateKeyPair("ES256", "test-kid-1")
	if err != nil {
		t.Fatalf("generate key pair: %v", err)
	}

	// Create test client.
	secretHash, err := crypto.HashBcrypt("test-secret")
	if err != nil {
		t.Fatalf("hash bcrypt: %v", err)
	}
	c := &client.Client{
		ID:           "introspect-dpop-client",
		SecretHash:   secretHash,
		RedirectURIs: []string{"http://localhost/callback"},
		Status:       client.StatusActive,
		IssuedAt:     time.Now(),
	}
	if err := stores.Client.Create(context.Background(), c); err != nil {
		t.Fatalf("create client: %v", err)
	}

	// Create test user.
	now := time.Now().UTC()
	testUser := &user.User{
		ID:        "user-dpop-1",
		Email:     "userdpop@example.com",
		Role:      user.RoleUser,
		Status:    user.StatusActive,
		Provider:  user.ProviderLocal,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := stores.User.Create(context.Background(), testUser); err != nil {
		t.Fatalf("create user: %v", err)
	}

	// Sign a DPoP-bound token (with cnf.jkt).
	dpopKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate dpop key: %v", err)
	}
	expectedJKT, err := crypto.ComputeJKT(jose.JSONWebKey{Key: &dpopKey.PublicKey})
	if err != nil {
		t.Fatalf("compute jkt: %v", err)
	}

	claims := crypto.AccessTokenClaims{
		Issuer:    "https://auth.example.com",
		Subject:   "user-dpop-1",
		Audience:  []string{"https://auth.example.com"},
		ClientID:  "introspect-dpop-client",
		Scope:     "tools/query",
		JTI:       crypto.GenerateRandomString(16),
		IssuedAt:  now.Unix(),
		Expiry:    now.Add(15 * time.Minute).Unix(),
		NotBefore: now.Unix(),
		Cnf:       map[string]interface{}{"jkt": expectedJKT},
	}

	accessToken, err := crypto.SignAccessToken(kp, claims)
	if err != nil {
		t.Fatalf("sign access token: %v", err)
	}

	// Create introspection service with mock JWKS.
	jwksMock := &mockJWKSBuild{kp: kp}
	svc := services.NewIntrospectionService(
		jwksMock, stores.Revocation, stores.MachineToken, stores.Client, stores.User,
		staticIssuerForTest("https://auth.example.com"), obs, nil,
	)

	resp, err := svc.IntrospectToken(context.Background(), input.IntrospectRequest{
		Token:        accessToken,
		ClientID:     "introspect-dpop-client",
		ClientSecret: "test-secret",
	})
	if err != nil {
		t.Fatalf("introspect: %v", err)
	}

	if !resp.Active {
		t.Fatal("expected token to be active")
	}
	if resp.TokenType != "DPoP" {
		t.Errorf("token_type: got %q, want DPoP", resp.TokenType)
	}
	if resp.Cnf == nil {
		t.Fatal("cnf missing from introspection response")
	}
	gotJKT, ok := resp.Cnf["jkt"].(string)
	if !ok || gotJKT == "" {
		t.Fatal("cnf.jkt missing or empty")
	}
	if gotJKT != expectedJKT {
		t.Errorf("cnf.jkt: got %q, want %q", gotJKT, expectedJKT)
	}
}

// TestIntrospect_StandardBearerToken_NoCnf verifies that introspection of a
// standard Bearer token returns token_type=Bearer and no cnf claim.
func TestIntrospect_StandardBearerToken_NoCnf(t *testing.T) {
	stores := testdata.SetupTestStores(t)
	obs := testObs()

	kp, err := crypto.GenerateKeyPair("ES256", "test-kid-2")
	if err != nil {
		t.Fatalf("generate key pair: %v", err)
	}

	secretHash, err := crypto.HashBcrypt("test-secret")
	if err != nil {
		t.Fatalf("hash bcrypt: %v", err)
	}
	c := &client.Client{
		ID:           "introspect-bearer-client",
		SecretHash:   secretHash,
		RedirectURIs: []string{"http://localhost/callback"},
		Status:       client.StatusActive,
		IssuedAt:     time.Now(),
	}
	if err := stores.Client.Create(context.Background(), c); err != nil {
		t.Fatalf("create client: %v", err)
	}

	now := time.Now().UTC()
	testUser := &user.User{
		ID:        "user-bearer-1",
		Email:     "userbearer@example.com",
		Role:      user.RoleUser,
		Status:    user.StatusActive,
		Provider:  user.ProviderLocal,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := stores.User.Create(context.Background(), testUser); err != nil {
		t.Fatalf("create user: %v", err)
	}

	// Sign a standard Bearer token (no cnf).
	claims := crypto.AccessTokenClaims{
		Issuer:    "https://auth.example.com",
		Subject:   "user-bearer-1",
		Audience:  []string{"https://auth.example.com"},
		ClientID:  "introspect-bearer-client",
		Scope:     "tools/query",
		JTI:       crypto.GenerateRandomString(16),
		IssuedAt:  now.Unix(),
		Expiry:    now.Add(15 * time.Minute).Unix(),
		NotBefore: now.Unix(),
		// No Cnf — standard Bearer.
	}

	accessToken, err := crypto.SignAccessToken(kp, claims)
	if err != nil {
		t.Fatalf("sign access token: %v", err)
	}

	jwksMock := &mockJWKSBuild{kp: kp}
	svc := services.NewIntrospectionService(
		jwksMock, stores.Revocation, stores.MachineToken, stores.Client, stores.User,
		staticIssuerForTest("https://auth.example.com"), obs, nil,
	)

	resp, err := svc.IntrospectToken(context.Background(), input.IntrospectRequest{
		Token:        accessToken,
		ClientID:     "introspect-bearer-client",
		ClientSecret: "test-secret",
	})
	if err != nil {
		t.Fatalf("introspect: %v", err)
	}

	if !resp.Active {
		t.Fatal("expected token to be active")
	}
	if resp.TokenType != "Bearer" {
		t.Errorf("token_type: got %q, want Bearer", resp.TokenType)
	}
	if resp.Cnf != nil {
		t.Error("cnf should be nil for standard Bearer token")
	}
}

// TestToken_ExchangeCode_DPoPReplay_Rejected verifies that replaying the same
// DPoP proof JTI is rejected.
func TestToken_ExchangeCode_DPoPReplay_Rejected(t *testing.T) {
	setup := newDPoPTokenTestSetup(t)

	// Create a DPoP proof.
	signer, err := crypto.NewDPoPSigner(setup.dpopKey, jose.ES256)
	if err != nil {
		t.Fatalf("create dpop signer: %v", err)
	}

	fixedJTI := "fixed-jti-for-replay-test"
	proof, err := crypto.CreateDPoPProof(signer, fixedJTI, "POST", "https://auth.example.com/oauth/token", time.Now(), "", "")
	if err != nil {
		t.Fatalf("create dpop proof: %v", err)
	}

	// First exchange with this proof — should succeed.
	c1, code1, verifier1 := setup.createSessionWithCode(t)
	_, err = setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code1,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c1.ID,
		CodeVerifier: verifier1,
		DPoPProof:    proof,
		HTTPMethod:   "POST",
		HTTPURL:      "https://auth.example.com/oauth/token",
	})
	if err != nil {
		t.Fatalf("first exchange should succeed: %v", err)
	}

	// Second exchange with the same proof JTI — should fail with replay error.
	// Need a new session since auth codes are single-use.
	c2, code2, verifier2 := setup.createSessionWithCode(t)

	// Create a new proof with the same JTI.
	proof2, err := crypto.CreateDPoPProof(signer, fixedJTI, "POST", "https://auth.example.com/oauth/token", time.Now(), "", "")
	if err != nil {
		t.Fatalf("create dpop proof 2: %v", err)
	}

	_, err = setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code2,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c2.ID,
		CodeVerifier: verifier2,
		DPoPProof:    proof2,
		HTTPMethod:   "POST",
		HTTPURL:      "https://auth.example.com/oauth/token",
	})
	if err == nil {
		t.Fatal("expected error for replayed DPoP JTI")
	}
	if !isDPoPReplayError(err) {
		t.Errorf("expected DPoP replay error, got: %v", err)
	}
}

// isDPoPError checks if the error is a DPoP-related domain error.
func isDPoPError(err error) bool {
	var de domain.Error
	if !errors.As(err, &de) {
		return false
	}
	code := de.Code()
	return code == "invalid_dpop_proof" || code == "use_dpop_nonce"
}

// isDPoPReplayError checks if the error is specifically a DPoP replay error.
func isDPoPReplayError(err error) bool {
	return errors.Is(err, domain.ErrDPoPReplay)
}

// ---------------------------------------------------------------------------
// DPoP on the other three grants.
// ---------------------------------------------------------------------------

// DPoP validation is implemented once per grant service (validateDPoP on
// TokenService, ClientCredentialsService, JWTBearerService and
// TokenExchangeService) rather than shared, so each copy needs the same
// contract pinned. The tests above cover the authorization-code and refresh
// paths on TokenService; the section below runs one scenario table against
// the other three grants through the harness each service test file already
// provides.

const dpopTokenURL = "https://auth.example.com/oauth/token"

// newDPoPClientKey generates a client DPoP key pair (ES256).
func newDPoPClientKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate dpop key: %v", err)
	}
	return key
}

// signDPoPProof builds a DPoP proof JWT signed by key with every claim the
// caller wants to control. iat and nonce are explicit so a scenario can
// present a stale or nonce-bearing proof without a second helper.
func signDPoPProof(t *testing.T, key *ecdsa.PrivateKey, jti, method, uri string, iat time.Time, nonce string) string {
	t.Helper()
	signer, err := crypto.NewDPoPSigner(key, jose.ES256)
	if err != nil {
		t.Fatalf("create dpop signer: %v", err)
	}
	proof, err := crypto.CreateDPoPProof(signer, jti, method, uri, iat, nonce, "")
	if err != nil {
		t.Fatalf("create dpop proof: %v", err)
	}
	return proof
}

// freshDPoPProof is signDPoPProof with a random jti, iat=now and no nonce.
func freshDPoPProof(t *testing.T, key *ecdsa.PrivateKey, method, uri string) string {
	t.Helper()
	return signDPoPProof(t, key, crypto.GenerateRandomString(16), method, uri, time.Now(), "")
}

// dpopConfigProvider returns the static DPoP config the grant suites wire.
func dpopConfigProvider(enabled, requireNonce bool) output.DPoPConfigProvider {
	return static.NewDPoPConfigProvider(output.DPoPConfig{
		Enabled:       enabled,
		ProofLifetime: 60 * time.Second,
		RequireNonce:  requireNonce,
		NonceTTL:      60 * time.Second,
	})
}

// failingDPoPConfigProvider always errors, to assert every grant fails
// closed on a DPoP config-resolution error rather than issuing a bearer
// token for a request that presented a proof.
type failingDPoPConfigProvider struct{ err error }

func (p failingDPoPConfigProvider) Config(context.Context) (output.DPoPConfig, error) {
	return output.DPoPConfig{}, p.err
}

// assertCnfJKT checks whether the access token carries cnf.jkt and, when it
// must, that the thumbprint is the one of key.
func assertCnfJKT(t *testing.T, accessToken string, key *ecdsa.PrivateKey, wantBound bool) {
	t.Helper()
	claims := parseClaims(t, accessToken)
	cnf, hasCnf := claims["cnf"].(map[string]any)
	if !wantBound {
		if hasCnf {
			t.Errorf("cnf claim present on a token that must be plain Bearer: %v", cnf)
		}
		return
	}
	if !hasCnf {
		t.Fatal("cnf claim missing from DPoP-bound token")
	}
	jkt, _ := cnf["jkt"].(string)
	want, err := crypto.ComputeJKT(jose.JSONWebKey{Key: &key.PublicKey})
	if err != nil {
		t.Fatalf("compute expected jkt: %v", err)
	}
	if jkt != want {
		t.Errorf("cnf.jkt = %q, want %q", jkt, want)
	}
}

// dpopGrant is one grant service under test, wrapped so the scenario table
// below does not care which request type it is filling in. Every issue call
// must be independently valid (fresh assertion, fresh subject token) because
// several scenarios issue twice.
type dpopGrant struct {
	// nonce is the DPoP nonce store the scenario wires; also used to issue
	// a nonce or probe a jti directly.
	nonce output.DPoPNonceStore
	// wire installs a DPoP nonce store and config on the service.
	wire func(store output.DPoPNonceStore, cfg output.DPoPConfigProvider)
	// issue runs the grant with the given DPoP request fields and returns the
	// access token and token_type.
	issue func(t *testing.T, proof, method, url string) (accessToken, tokenType string, err error)
	// setDPoPMetrics points the service's DPoP proof counters at the given
	// validated and rejected counters.
	setDPoPMetrics func(validated, rejected metric.Int64Counter)
}

// runDPoPGrantScenarios is the shared scenario table. newGrant builds a
// fresh, isolated service per subtest; wiring DPoP is the scenario's job.
func runDPoPGrantScenarios(t *testing.T, newGrant func(t *testing.T) *dpopGrant) {
	t.Helper()

	t.Run("ValidProof_BindsJKT", func(t *testing.T) {
		g := newGrant(t)
		g.wire(g.nonce, dpopConfigProvider(true, false))
		key := newDPoPClientKey(t)

		tok, tokenType, err := g.issue(t, freshDPoPProof(t, key, "POST", dpopTokenURL), "POST", dpopTokenURL)
		if err != nil {
			t.Fatalf("issue: %v", err)
		}
		if tokenType != "DPoP" {
			t.Errorf("token_type = %q, want DPoP", tokenType)
		}
		assertCnfJKT(t, tok, key, true)
	})

	t.Run("NoProof_PlainBearer", func(t *testing.T) {
		g := newGrant(t)
		g.wire(g.nonce, dpopConfigProvider(true, false))

		tok, tokenType, err := g.issue(t, "", "", "")
		if err != nil {
			t.Fatalf("issue: %v", err)
		}
		if tokenType != "Bearer" {
			t.Errorf("token_type = %q, want Bearer", tokenType)
		}
		assertCnfJKT(t, tok, nil, false)
	})

	// DPoP not wired at all (the default when dpop.enabled=false at boot):
	// a presented proof is ignored, never validated, and the token is Bearer.
	t.Run("DPoPNotWired_ProofIgnored", func(t *testing.T) {
		g := newGrant(t)
		key := newDPoPClientKey(t)

		tok, tokenType, err := g.issue(t, freshDPoPProof(t, key, "POST", dpopTokenURL), "POST", dpopTokenURL)
		if err != nil {
			t.Fatalf("issue: %v", err)
		}
		if tokenType != "Bearer" {
			t.Errorf("token_type = %q, want Bearer", tokenType)
		}
		assertCnfJKT(t, tok, key, false)
	})

	// Wired, but the resolved config reports Enabled=false (a substitute
	// provider toggling per request): same outcome as not wired, and the
	// proof's jti must not be consumed since it was never validated.
	t.Run("DPoPDisabledByConfig_ProofIgnored", func(t *testing.T) {
		g := newGrant(t)
		g.wire(g.nonce, dpopConfigProvider(false, false))
		key := newDPoPClientKey(t)

		jti := "jti-not-consumed"
		proof := signDPoPProof(t, key, jti, "POST", dpopTokenURL, time.Now(), "")
		tok, tokenType, err := g.issue(t, proof, "POST", dpopTokenURL)
		if err != nil {
			t.Fatalf("issue: %v", err)
		}
		if tokenType != "Bearer" {
			t.Errorf("token_type = %q, want Bearer", tokenType)
		}
		assertCnfJKT(t, tok, key, false)
		if err := g.nonce.ConsumeJTI(context.Background(), jti, time.Now().Add(time.Minute)); err != nil {
			t.Errorf("jti was consumed although the proof was never validated: %v", err)
		}
	})

	t.Run("MalformedProof_Rejected", func(t *testing.T) {
		g := newGrant(t)
		g.wire(g.nonce, dpopConfigProvider(true, false))

		_, _, err := g.issue(t, "not-a-jwt", "POST", dpopTokenURL)
		if !errors.Is(err, domain.ErrDPoPInvalidProof) {
			t.Fatalf("err = %v, want ErrDPoPInvalidProof", err)
		}
	})

	t.Run("ReplayedJTI_Rejected", func(t *testing.T) {
		g := newGrant(t)
		g.wire(g.nonce, dpopConfigProvider(true, false))
		key := newDPoPClientKey(t)

		jti := "jti-replayed"
		first := signDPoPProof(t, key, jti, "POST", dpopTokenURL, time.Now(), "")
		if _, _, err := g.issue(t, first, "POST", dpopTokenURL); err != nil {
			t.Fatalf("first issue: %v", err)
		}

		// A new, otherwise valid proof reusing the jti.
		second := signDPoPProof(t, key, jti, "POST", dpopTokenURL, time.Now(), "")
		_, _, err := g.issue(t, second, "POST", dpopTokenURL)
		if !errors.Is(err, domain.ErrDPoPReplay) {
			t.Fatalf("err = %v, want ErrDPoPReplay", err)
		}
	})

	t.Run("WrongHTM_Rejected", func(t *testing.T) {
		g := newGrant(t)
		g.wire(g.nonce, dpopConfigProvider(true, false))
		key := newDPoPClientKey(t)

		proof := freshDPoPProof(t, key, "GET", dpopTokenURL)
		_, _, err := g.issue(t, proof, "POST", dpopTokenURL)
		if !errors.Is(err, domain.ErrDPoPInvalidProof) {
			t.Fatalf("err = %v, want ErrDPoPInvalidProof", err)
		}
	})

	t.Run("WrongHTU_Rejected", func(t *testing.T) {
		g := newGrant(t)
		g.wire(g.nonce, dpopConfigProvider(true, false))
		key := newDPoPClientKey(t)

		proof := freshDPoPProof(t, key, "POST", "https://evil.example.com/oauth/token")
		_, _, err := g.issue(t, proof, "POST", dpopTokenURL)
		if !errors.Is(err, domain.ErrDPoPInvalidProof) {
			t.Fatalf("err = %v, want ErrDPoPInvalidProof", err)
		}
	})

	t.Run("StaleIAT_Rejected", func(t *testing.T) {
		g := newGrant(t)
		g.wire(g.nonce, dpopConfigProvider(true, false))
		key := newDPoPClientKey(t)

		// ProofLifetime is 60s; ten minutes old is well outside it.
		proof := signDPoPProof(t, key, crypto.GenerateRandomString(16), "POST", dpopTokenURL, time.Now().Add(-10*time.Minute), "")
		_, _, err := g.issue(t, proof, "POST", dpopTokenURL)
		if !errors.Is(err, domain.ErrDPoPInvalidProof) {
			t.Fatalf("err = %v, want ErrDPoPInvalidProof", err)
		}
	})

	t.Run("NonceRequired_MissingNonce_Rejected", func(t *testing.T) {
		g := newGrant(t)
		g.wire(g.nonce, dpopConfigProvider(true, true))
		key := newDPoPClientKey(t)

		_, _, err := g.issue(t, freshDPoPProof(t, key, "POST", dpopTokenURL), "POST", dpopTokenURL)
		if !errors.Is(err, domain.ErrDPoPNonceRequired) {
			t.Fatalf("err = %v, want ErrDPoPNonceRequired", err)
		}
	})

	t.Run("NonceRequired_UnknownNonce_Rejected", func(t *testing.T) {
		g := newGrant(t)
		g.wire(g.nonce, dpopConfigProvider(true, true))
		key := newDPoPClientKey(t)

		proof := signDPoPProof(t, key, crypto.GenerateRandomString(16), "POST", dpopTokenURL, time.Now(), "nonce-the-server-never-issued")
		_, _, err := g.issue(t, proof, "POST", dpopTokenURL)
		if !errors.Is(err, domain.ErrDPoPNonceMismatch) {
			t.Fatalf("err = %v, want ErrDPoPNonceMismatch", err)
		}
	})

	t.Run("NonceRequired_IssuedNonce_BindsJKT", func(t *testing.T) {
		g := newGrant(t)
		g.wire(g.nonce, dpopConfigProvider(true, true))
		key := newDPoPClientKey(t)

		nonce, err := g.nonce.IssueNonce(context.Background(), time.Minute)
		if err != nil {
			t.Fatalf("issue nonce: %v", err)
		}
		proof := signDPoPProof(t, key, crypto.GenerateRandomString(16), "POST", dpopTokenURL, time.Now(), nonce)
		tok, tokenType, err := g.issue(t, proof, "POST", dpopTokenURL)
		if err != nil {
			t.Fatalf("issue: %v", err)
		}
		if tokenType != "DPoP" {
			t.Errorf("token_type = %q, want DPoP", tokenType)
		}
		assertCnfJKT(t, tok, key, true)
	})

	t.Run("ProofChecks_AreCounted", func(t *testing.T) {
		g := newGrant(t)
		g.wire(g.nonce, dpopConfigProvider(true, false))
		reader := sdkmetric.NewManualReader()
		provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
		meter := provider.Meter("dpop-grant-test")
		validated, err := meter.Int64Counter("authplane_dpop_proofs_validated_total")
		if err != nil {
			t.Fatal(err)
		}
		rejectedCtr, err := meter.Int64Counter("authplane_dpop_proofs_rejected_total")
		if err != nil {
			t.Fatal(err)
		}
		g.setDPoPMetrics(validated, rejectedCtr)
		key := newDPoPClientKey(t)

		if _, _, err := g.issue(t, freshDPoPProof(t, key, "POST", dpopTokenURL), "POST", dpopTokenURL); err != nil {
			t.Fatalf("issue with a valid proof: %v", err)
		}
		oversized := strings.Repeat("a", crypto.MaxDPoPProofBytes+1)
		if _, _, err := g.issue(t, oversized, "POST", dpopTokenURL); !errors.Is(err, crypto.ErrDPoPProofTooLarge) {
			t.Fatalf("err = %v, want ErrDPoPProofTooLarge", err)
		}

		if got := sumPoints(counterPoints(t, reader, "authplane_dpop_proofs_validated_total")); got != 1 {
			t.Errorf("validated = %d, want 1", got)
		}
		rejected := counterPoints(t, reader, "authplane_dpop_proofs_rejected_total")
		if len(rejected) != 1 || rejected[0].Value != 1 {
			t.Fatalf("rejected points = %+v, want one point of 1", rejected)
		}
		if reason, _ := rejected[0].Attributes.Value(attribute.Key("reason")); reason.AsString() != "too_large" {
			t.Errorf("reason = %q, want too_large", reason.AsString())
		}
	})

	t.Run("ConfigError_FailsClosed", func(t *testing.T) {
		g := newGrant(t)
		wantErr := errors.New("dpop config unavailable")
		g.wire(g.nonce, failingDPoPConfigProvider{err: wantErr})
		key := newDPoPClientKey(t)

		tok, _, err := g.issue(t, freshDPoPProof(t, key, "POST", dpopTokenURL), "POST", dpopTokenURL)
		if !errors.Is(err, wantErr) {
			t.Fatalf("err = %v, want it to wrap %v", err, wantErr)
		}
		if !strings.Contains(err.Error(), "resolve dpop config") {
			t.Errorf("err = %q, want the resolve-dpop-config wrap", err)
		}
		if tok != "" {
			t.Error("an access token was issued despite the config error")
		}
	})
}

func TestClientCredentials_DPoP(t *testing.T) {
	runDPoPGrantScenarios(t, func(t *testing.T) *dpopGrant {
		setup := newCCTestSetup(t)
		c, secret := setup.createConfidentialClient(t, "read write")
		return &dpopGrant{
			nonce:          setup.h.Stores.DPoPNonce,
			wire:           setup.svc.WithDPoP,
			setDPoPMetrics: func(v, r metric.Int64Counter) { services.SetDPoPMetricsForTest(setup.svc, v, r) },
			issue: func(t *testing.T, proof, method, url string) (string, string, error) {
				resp, err := setup.svc.Exchange(context.Background(), input.ClientCredentialsRequest{
					ClientID:     c.ID,
					ClientSecret: secret,
					Scope:        "read",
					DPoPProof:    proof,
					HTTPMethod:   method,
					HTTPURL:      url,
				})
				if err != nil {
					return "", "", err
				}
				return resp.AccessToken, resp.TokenType, nil
			},
		}
	})
}

func TestJWTBearerGrant_DPoP(t *testing.T) {
	runDPoPGrantScenarios(t, func(t *testing.T) *dpopGrant {
		setup := newJWTBearerTestSetup(t)
		c, secret := setup.createJWTBearerClient(t, "read write")
		return &dpopGrant{
			nonce:          setup.h.Stores.DPoPNonce,
			wire:           setup.svc.WithDPoP,
			setDPoPMetrics: func(v, r metric.Int64Counter) { services.SetDPoPMetricsForTest(setup.svc, v, r) },
			issue: func(t *testing.T, proof, method, url string) (string, string, error) {
				// Assertion jtis are single-use; mint one per call.
				raw := setup.signTestIDJAG(t, setup.validAssertion(c.ID))
				resp, err := setup.svc.GrantJWTBearer(context.Background(), input.JWTBearerRequest{
					Assertion:    raw,
					ClientID:     c.ID,
					ClientSecret: secret,
					Scope:        "read",
					DPoPProof:    proof,
					HTTPMethod:   method,
					HTTPURL:      url,
				})
				if err != nil {
					return "", "", err
				}
				return resp.AccessToken, resp.TokenType, nil
			},
		}
	})
}

func TestTokenExchange_DPoP(t *testing.T) {
	runDPoPGrantScenarios(t, func(t *testing.T) *dpopGrant {
		setup := newTETestSetup(t, output.TokenExchangeConfig{
			AllowSelfExchange: true,
			MaxChainDepth:     5,
			TokenExpiry:       15 * time.Minute,
		})
		c, secret := setup.createTEClient(t, []string{"urn:ietf:params:oauth:grant-type:token-exchange"}, "read write delete")
		return &dpopGrant{
			nonce:          setup.h.Stores.DPoPNonce,
			wire:           setup.svc.WithDPoP,
			setDPoPMetrics: func(v, r metric.Int64Counter) { services.SetDPoPMetricsForTest(setup.svc, v, r) },
			issue: func(t *testing.T, proof, method, url string) (string, string, error) {
				subjectToken := setup.mintSubjectToken(t, defaultSubjectClaims(c.ID))
				resp, err := setup.svc.Exchange(context.Background(), input.TokenExchangeRequest{
					SubjectToken:     subjectToken,
					SubjectTokenType: "urn:ietf:params:oauth:token-type:access_token",
					Scope:            "read",
					ClientID:         c.ID,
					ClientSecret:     secret,
					DPoPProof:        proof,
					HTTPMethod:       method,
					HTTPURL:          url,
				})
				if err != nil {
					return "", "", err
				}
				return resp.AccessToken, resp.TokenType, nil
			},
		}
	})
}

// counterPoints collects reader and returns the int64 sum points of name.
func counterPoints(t *testing.T, reader *sdkmetric.ManualReader, name string) []metricdata.DataPoint[int64] {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == name {
				sum, ok := m.Data.(metricdata.Sum[int64])
				if !ok {
					t.Fatalf("%s: data %T, want Sum[int64]", name, m.Data)
				}
				return sum.DataPoints
			}
		}
	}
	return nil
}

// sumPoints adds the values of a counter's data points.
func sumPoints(points []metricdata.DataPoint[int64]) int64 {
	var n int64
	for _, p := range points {
		n += p.Value
	}
	return n
}

// TestToken_Refresh_RejectedDPoPProof_KeepsTheRefreshToken: a proof the
// server rejects (here a wrong htu; the use_dpop_nonce challenge takes the
// same path) must not spend the refresh token. The client's corrected retry
// then succeeds instead of tripping reuse detection and revoking the family.
func TestToken_Refresh_RejectedDPoPProof_KeepsTheRefreshToken(t *testing.T) {
	setup := newDPoPTokenTestSetup(t)
	c, code, verifier := setup.createSessionWithCode(t)

	resp1, err := setup.tokenSvc.ExchangeCode(context.Background(), input.ExchangeCodeRequest{
		Code:         code,
		RedirectURI:  "https://app.example.com/callback",
		ClientID:     c.ID,
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	badProof := setup.createDPoPProof(t, "POST", "https://elsewhere.example.com/oauth/token")
	if _, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: resp1.RefreshToken,
		ClientID:     c.ID,
		DPoPProof:    badProof,
		HTTPMethod:   "POST",
		HTTPURL:      "https://auth.example.com/oauth/token",
	}); err == nil {
		t.Fatal("refresh with a proof for another URL: want an error, got none")
	}

	goodProof := setup.createDPoPProof(t, "POST", "https://auth.example.com/oauth/token")
	resp2, err := setup.tokenSvc.RefreshToken(context.Background(), input.RefreshTokenRequest{
		RefreshToken: resp1.RefreshToken,
		ClientID:     c.ID,
		DPoPProof:    goodProof,
		HTTPMethod:   "POST",
		HTTPURL:      "https://auth.example.com/oauth/token",
	})
	if err != nil {
		t.Fatalf("retry with a valid proof after a rejected one: %v", err)
	}
	if resp2.TokenType != "DPoP" {
		t.Errorf("token_type: got %q, want DPoP", resp2.TokenType)
	}
}

// RFC 9449 §5: a refresh token issued under DPoP to a public client is bound
// to that key. Refreshing without a proof, or with a proof for another key, is
// refused before the token is spent, so the family survives and the holder of
// the key can still refresh. The rotated token stays bound.
func TestToken_Refresh_PublicClientRefreshTokenIsBoundToDPoPKey(t *testing.T) {
	setup := newDPoPTokenTestSetup(t)
	c, code, verifier := setup.createSessionWithCode(t)
	ctx := context.Background()
	const tokenURL = "https://auth.example.com/oauth/token"

	resp1, err := setup.tokenSvc.ExchangeCode(ctx, input.ExchangeCodeRequest{
		Code: code, RedirectURI: "https://app.example.com/callback", ClientID: c.ID, CodeVerifier: verifier,
		DPoPProof: setup.createDPoPProof(t, "POST", tokenURL), HTTPMethod: "POST", HTTPURL: tokenURL,
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	for name, proof := range map[string]string{
		"no proof":            "",
		"another key's proof": freshDPoPProof(t, otherKey, "POST", tokenURL),
	} {
		_, err := setup.tokenSvc.RefreshToken(ctx, input.RefreshTokenRequest{
			RefreshToken: resp1.RefreshToken, ClientID: c.ID,
			DPoPProof: proof, HTTPMethod: "POST", HTTPURL: tokenURL,
		})
		if !errors.Is(err, domain.ErrDPoPKeyMismatch) {
			t.Fatalf("refresh with %s: err = %v, want ErrDPoPKeyMismatch", name, err)
		}
	}

	resp2, err := setup.tokenSvc.RefreshToken(ctx, input.RefreshTokenRequest{
		RefreshToken: resp1.RefreshToken, ClientID: c.ID,
		DPoPProof: setup.createDPoPProof(t, "POST", tokenURL), HTTPMethod: "POST", HTTPURL: tokenURL,
	})
	if err != nil {
		t.Fatalf("refresh with the bound key after refused attempts: %v", err)
	}
	if resp2.TokenType != "DPoP" {
		t.Errorf("token_type = %q, want DPoP", resp2.TokenType)
	}

	// The rotated refresh token is bound to the same key.
	if _, err := setup.tokenSvc.RefreshToken(ctx, input.RefreshTokenRequest{
		RefreshToken: resp2.RefreshToken, ClientID: c.ID, HTTPMethod: "POST", HTTPURL: tokenURL,
	}); !errors.Is(err, domain.ErrDPoPKeyMismatch) {
		t.Fatalf("rotated token without a proof: err = %v, want ErrDPoPKeyMismatch", err)
	}
}

// A refresh token issued without DPoP stays unbound: refreshing it without a
// proof still works, as before.
func TestToken_Refresh_UnboundRefreshTokenStillRefreshesWithoutProof(t *testing.T) {
	setup := newDPoPTokenTestSetup(t)
	c, code, verifier := setup.createSessionWithCode(t)
	ctx := context.Background()

	resp1, err := setup.tokenSvc.ExchangeCode(ctx, input.ExchangeCodeRequest{
		Code: code, RedirectURI: "https://app.example.com/callback", ClientID: c.ID, CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	resp2, err := setup.tokenSvc.RefreshToken(ctx, input.RefreshTokenRequest{RefreshToken: resp1.RefreshToken, ClientID: c.ID})
	if err != nil {
		t.Fatalf("refresh unbound token without proof: %v", err)
	}
	if resp2.TokenType != "Bearer" {
		t.Errorf("token_type = %q, want Bearer", resp2.TokenType)
	}
}
