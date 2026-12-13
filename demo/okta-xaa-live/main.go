// Command okta-xaa-live runs a live Cross App Access (ID-JAG) check of
// AuthPlane against a real Okta org.
//
// AuthPlane plays the resource application's authorization server. The
// program signs a test user in to Okta, has the requesting app (an Okta AI
// agent) exchange the user's ID token at Okta's org authorization server
// for an ID-JAG whose audience is AuthPlane's issuer, then redeems that
// ID-JAG at AuthPlane with the jwt-bearer grant (RFC 7523).
//
// Two steps:
//
//	go run ./demo/okta-xaa-live setup   # registers Okta in AuthPlane, prints the client id
//	go run ./demo/okta-xaa-live run     # the live flow and its checks
//
// Configuration comes only from environment variables (see README.md).
// The program never prints a token, password or client secret: it prints
// one PASS/FAIL line per check and the claim names it saw.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	grantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"        //nolint:gosec // G101: a grant type URN, not a credential
	grantJWTBearer     = "urn:ietf:params:oauth:grant-type:jwt-bearer"            //nolint:gosec // G101: a grant type URN, not a credential
	tokenTypeIDJAG     = "urn:ietf:params:oauth:token-type:id-jag"                //nolint:gosec // G101: a token type URN, not a credential
	tokenTypeIDToken   = "urn:ietf:params:oauth:token-type:id_token"              //nolint:gosec // G101: a token type URN, not a credential
	assertionTypeJWT   = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" //nolint:gosec // G101: an assertion type URN, not a credential
)

type config struct {
	// Okta side.
	OktaOrg         string // https://<org>.okta.com
	AgentClientID   string // requesting app's client id at Okta
	AgentKeyFile    string // PEM private key the agent authenticates to Okta with
	AgentKeyID      string // kid of that key at Okta
	AgentRedirect   string // redirect URI registered on the agent's sign-in app
	UserLogin       string
	UserPassword    string
	DeniedLogin     string // optional: a user with no access to the resource app
	DeniedPassword  string
	Scope           string // scope set on the resource app's Cross App Access form
	SignInScope     string
	AuthPlaneIssuer string // public issuer (what Okta puts in aud)
	AuthPlaneURL    string // where this program reaches AuthPlane's public port
	AdminURL        string
	AdminKey        string
	StateDir        string
}

func env(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

func loadConfig() config {
	c := config{
		OktaOrg:         strings.TrimRight(env("OKTA_ORG", ""), "/"),
		AgentClientID:   env("OKTA_AGENT_CLIENT_ID", ""),
		AgentKeyFile:    env("OKTA_AGENT_KEY_FILE", ""),
		AgentKeyID:      env("OKTA_AGENT_KEY_ID", ""),
		AgentRedirect:   env("OKTA_AGENT_REDIRECT_URI", ""),
		UserLogin:       env("OKTA_USER_LOGIN", ""),
		UserPassword:    os.Getenv("OKTA_USER_PASSWORD"),
		DeniedLogin:     env("OKTA_DENIED_USER_LOGIN", ""),
		DeniedPassword:  os.Getenv("OKTA_DENIED_USER_PASSWORD"),
		Scope:           env("OKTA_XAA_SCOPE", ""),
		SignInScope:     env("OKTA_SIGNIN_SCOPE", "openid profile email"),
		AuthPlaneIssuer: strings.TrimRight(env("AUTHPLANE_ISSUER", ""), "/"),
		AuthPlaneURL:    strings.TrimRight(env("AUTHPLANE_URL", "http://127.0.0.1:9000"), "/"),
		AdminURL:        strings.TrimRight(env("AUTHPLANE_ADMIN_URL", "http://127.0.0.1:9001"), "/"),
		AdminKey:        os.Getenv("AUTHPLANE_ADMIN_KEY"),
		StateDir:        env("STATE_DIR", "./okta-xaa-state"),
	}
	return c
}

func (c config) require(names ...string) error {
	vals := map[string]string{
		"OKTA_ORG": c.OktaOrg, "OKTA_AGENT_CLIENT_ID": c.AgentClientID,
		"OKTA_AGENT_KEY_FILE": c.AgentKeyFile, "OKTA_AGENT_KEY_ID": c.AgentKeyID,
		"OKTA_AGENT_REDIRECT_URI": c.AgentRedirect, "OKTA_USER_LOGIN": c.UserLogin,
		"OKTA_USER_PASSWORD": c.UserPassword, "OKTA_XAA_SCOPE": c.Scope,
		"AUTHPLANE_ISSUER": c.AuthPlaneIssuer, "AUTHPLANE_ADMIN_KEY": c.AdminKey,
	}
	var missing []string
	for _, n := range names {
		if vals[n] == "" {
			missing = append(missing, n)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing environment variables: %s", strings.Join(missing, ", "))
	}
	return nil
}

// state is what setup leaves for run. The file is mode 0600.
type state struct {
	IDPID             string `json:"idp_id"`
	ClientID          string `json:"client_id"`
	ClientSecret      string `json:"client_secret"`
	OtherClientID     string `json:"other_client_id"`
	OtherClientSecret string `json:"other_client_secret"`
	PolicyID          string `json:"policy_id"`
	AuthPlaneIssuer   string `json:"authplane_issuer"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: okta-xaa-live setup|run")
		os.Exit(2)
	}
	cfg := loadConfig()
	var err error
	switch os.Args[1] {
	case "setup":
		err = setup(cfg)
	case "run":
		err = run(cfg)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// ---------------------------------------------------------------- setup

func setup(cfg config) error {
	if err := cfg.require("OKTA_ORG", "OKTA_XAA_SCOPE", "AUTHPLANE_ISSUER", "AUTHPLANE_ADMIN_KEY"); err != nil {
		return err
	}
	var st state
	st.AuthPlaneIssuer = cfg.AuthPlaneIssuer

	// Trusted IdP: the Okta org. No jwks_uri: AuthPlane finds Okta's keys
	// through OIDC discovery (the org's RFC 8414 document names none).
	var idp struct {
		ID      string `json:"id"`
		JWKSUri string `json:"jwks_uri"`
	}
	if err := admin(cfg, "POST", "/admin/idps", map[string]any{
		"name": "okta", "issuer": cfg.OktaOrg,
	}, &idp); err != nil {
		return fmt.Errorf("register IdP: %w", err)
	}
	st.IDPID = idp.ID
	fmt.Printf("IdP registered: id=%s jwks_uri=%s\n", idp.ID, idp.JWKSUri)

	mk := func(name string) (string, string, error) {
		var out struct {
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
		}
		err := admin(cfg, "POST", "/admin/clients", map[string]any{
			"client_name":                name,
			"redirect_uris":              []string{},
			"grant_types":                []string{grantJWTBearer},
			"token_endpoint_auth_method": "client_secret_post",
			"scope":                      cfg.Scope,
		}, &out)
		return out.ClientID, out.ClientSecret, err
	}
	var err error
	if st.ClientID, st.ClientSecret, err = mk("app-1"); err != nil {
		return fmt.Errorf("create client: %w", err)
	}
	// A second client with no XAA policy, for the wrong-client refusal.
	if st.OtherClientID, st.OtherClientSecret, err = mk("app-1-other"); err != nil {
		return fmt.Errorf("create second client: %w", err)
	}

	var pol struct {
		ID string `json:"id"`
	}
	if err := admin(cfg, "POST", "/admin/xaa/policies", map[string]any{
		"name": "okta-xaa", "idp_id": st.IDPID,
		"client_ids": []string{st.ClientID},
		"scopes":     strings.Fields(cfg.Scope),
	}, &pol); err != nil {
		return fmt.Errorf("create XAA policy: %w", err)
	}
	st.PolicyID = pol.ID

	if err := saveState(cfg, st); err != nil {
		return err
	}
	fmt.Printf("Client for the Okta connection (\"client ID at the resource\"): %s\n", st.ClientID)
	fmt.Printf("Second client (no policy): %s\n", st.OtherClientID)
	fmt.Println("Secrets kept in", filepath.Join(cfg.StateDir, "state.json"), "(mode 0600).")
	return nil
}

// ---------------------------------------------------------------- run

type result struct {
	name string
	ok   bool
	note string
}

func run(cfg config) error {
	if err := cfg.require("OKTA_ORG", "OKTA_AGENT_CLIENT_ID", "OKTA_AGENT_KEY_FILE",
		"OKTA_AGENT_KEY_ID", "OKTA_AGENT_REDIRECT_URI", "OKTA_USER_LOGIN",
		"OKTA_USER_PASSWORD", "OKTA_XAA_SCOPE", "AUTHPLANE_ISSUER"); err != nil {
		return err
	}
	st, err := loadState(cfg)
	if err != nil {
		return err
	}
	if st.AuthPlaneIssuer != cfg.AuthPlaneIssuer {
		return fmt.Errorf("state was made for issuer %s, not %s: run setup again", st.AuthPlaneIssuer, cfg.AuthPlaneIssuer)
	}
	key, err := loadKey(cfg.AgentKeyFile)
	if err != nil {
		return err
	}
	ok := &oktaClient{cfg: cfg, key: key}

	var results []result
	add := func(name string, pass bool, format string, a ...any) {
		results = append(results, result{name, pass, fmt.Sprintf(format, a...)})
		mark := "PASS"
		if !pass {
			mark = "FAIL"
		}
		fmt.Printf("%s  %s: %s\n", mark, name, fmt.Sprintf(format, a...))
	}

	idToken, err := ok.signIn(cfg.UserLogin, cfg.UserPassword)
	if err != nil {
		return fmt.Errorf("sign in at Okta: %w", err)
	}
	add("okta-sign-in", true, "ID token for the test user")

	jag, err := ok.idJAG(idToken)
	if err != nil {
		return fmt.Errorf("ID-JAG from Okta: %w", err)
	}
	hdr, claims := peek(jag)
	add("okta-id-jag", hdr["typ"] == "oauth-id-jag+jwt" && claims["aud"] == cfg.AuthPlaneIssuer &&
		claims["iss"] == cfg.OktaOrg && claims["client_id"] == st.ClientID,
		"typ=%v alg=%v aud matches=%v iss matches=%v client_id matches=%v claims=[%s]",
		hdr["typ"], hdr["alg"], claims["aud"] == cfg.AuthPlaneIssuer, claims["iss"] == cfg.OktaOrg,
		claims["client_id"] == st.ClientID, strings.Join(keys(claims), " "))

	// 1. Redeem at AuthPlane.
	status, body := redeem(cfg, jag, st.ClientID, st.ClientSecret)
	at, _ := body["access_token"].(string)
	add("redeem", status == 200 && at != "", "HTTP %d token_type=%v scope=%v error=%v",
		status, body["token_type"], body["scope"], body["error"])
	if at != "" {
		ah, ac := peek(at)
		add("access-token-shape", ah["typ"] == "at+jwt" && ac["iss"] == cfg.AuthPlaneIssuer && ac["act"] != nil &&
			hasScope(ac["scope"], cfg.Scope) && ac["client_id"] == st.ClientID,
			"typ=%v iss matches=%v act=%v scope=%v client_id matches=%v sub set=%v",
			ah["typ"], ac["iss"] == cfg.AuthPlaneIssuer, ac["act"], ac["scope"], ac["client_id"] == st.ClientID, ac["sub"] != nil)
		intro := introspect(cfg, at, st.ClientID, st.ClientSecret)
		add("introspection", intro["active"] == true, "active=%v", intro["active"])
	}

	// 2. Replay of the same ID-JAG.
	status, body = redeem(cfg, jag, st.ClientID, st.ClientSecret)
	add("refuse-replay", status == 400 && body["error"] == "invalid_grant", "HTTP %d error=%v", status, body["error"])

	// 3. A different AuthPlane client presents a fresh ID-JAG.
	if jag2, err := ok.idJAG(idToken); err == nil {
		status, body = redeem(cfg, jag2, st.OtherClientID, st.OtherClientSecret)
		add("refuse-wrong-client", status == 400 || status == 401, "HTTP %d error=%v", status, body["error"])
	} else {
		add("refuse-wrong-client", false, "could not get a second ID-JAG: %v", err)
	}

	// 4. A fresh ID-JAG with its signature altered.
	if jag3, err := ok.idJAG(idToken); err == nil {
		status, body = redeem(cfg, tamper(jag3), st.ClientID, st.ClientSecret)
		add("refuse-tampered", status == 400 && body["error"] == "invalid_grant", "HTTP %d error=%v", status, body["error"])
		// The refused copy must not have spent the real one.
		status, _ = redeem(cfg, jag3, st.ClientID, st.ClientSecret)
		add("untampered-still-valid", status == 200, "HTTP %d", status)
	} else {
		add("refuse-tampered", false, "could not get a third ID-JAG: %v", err)
	}

	// 5. A user with no access to the resource app: Okta must not issue one.
	if cfg.DeniedLogin != "" {
		denied, err := ok.signIn(cfg.DeniedLogin, cfg.DeniedPassword)
		if errors.Is(err, errAuthn) {
			add("refuse-user-without-access", false, "setup problem, the refused user's password step failed: %v", err)
		} else if err != nil {
			add("refuse-user-without-access", true, "Okta refused at sign-in: %v", err)
		} else if j, err := ok.idJAG(denied); err != nil {
			add("refuse-user-without-access", true, "Okta refused the ID-JAG: %v", err)
		} else {
			status, body = redeem(cfg, j, st.ClientID, st.ClientSecret)
			add("refuse-user-without-access", status != 200,
				"Okta issued an ID-JAG; AuthPlane answered HTTP %d error=%v", status, body["error"])
		}
	}

	failed := 0
	for _, r := range results {
		if !r.ok {
			failed++
		}
	}
	fmt.Printf("\n%d of %d checks passed\n", len(results)-failed, len(results))
	if failed > 0 {
		return errors.New("some checks failed")
	}
	return nil
}

// ---------------------------------------------------------------- Okta

// errAuthn marks a failure of the password step itself (wrong password,
// locked account): a setup problem, not Okta refusing access.
var errAuthn = errors.New("okta authn failed")

type oktaClient struct {
	cfg config
	key crypto.Signer
}

func (o *oktaClient) tokenURL() string { return o.cfg.OktaOrg + "/oauth2/v1/token" }

// clientAssertion is the private_key_jwt the agent authenticates with.
func (o *oktaClient) clientAssertion() (string, error) {
	alg := jose.ES256
	if _, isRSA := o.key.(*rsa.PrivateKey); isRSA {
		alg = jose.RS256
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: o.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", o.cfg.AgentKeyID))
	if err != nil {
		return "", err
	}
	now := time.Now()
	return jwt.Signed(signer).Claims(jwt.Claims{
		Issuer: o.cfg.AgentClientID, Subject: o.cfg.AgentClientID,
		Audience: jwt.Audience{o.tokenURL()}, ID: randHex(16),
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(2 * time.Minute)),
	}).Serialize()
}

// signIn returns an ID token for the user: authn API, then the
// authorization code flow with PKCE and the session token, then the code
// is swapped at the org token endpoint with private_key_jwt.
func (o *oktaClient) signIn(login, password string) (string, error) {
	var authn struct {
		Status       string `json:"status"`
		SessionToken string `json:"sessionToken"`
	}
	b, _ := json.Marshal(map[string]string{"username": login, "password": password})
	if err := call(http.MethodPost, o.cfg.OktaOrg+"/api/v1/authn", "application/json", bytes.NewReader(b), nil, &authn); err != nil {
		return "", fmt.Errorf("%w: %v", errAuthn, err)
	}
	if authn.Status != "SUCCESS" || authn.SessionToken == "" {
		return "", fmt.Errorf("%w: status %q", errAuthn, authn.Status)
	}

	verifier := randHex(32)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id": {o.cfg.AgentClientID}, "response_type": {"code"},
		"scope": {o.cfg.SignInScope}, "redirect_uri": {o.cfg.AgentRedirect},
		"state": {randHex(8)}, "nonce": {randHex(8)}, "sessionToken": {authn.SessionToken},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	// One request, no redirect following: the code is in the Location header.
	resp, err := roundTrip(http.MethodGet, o.cfg.OktaOrg+"/oauth2/v1/authorize?"+q.Encode())
	if err != nil {
		return "", err
	}
	_ = resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Query().Get("code") == "" {
		e := ""
		if loc != nil {
			e = loc.Query().Get("error") + " " + loc.Query().Get("error_description")
		}
		return "", fmt.Errorf("authorize gave no code (HTTP %d) %s", resp.StatusCode, strings.TrimSpace(e))
	}

	ca, err := o.clientAssertion()
	if err != nil {
		return "", err
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := postForm(o.tokenURL(), url.Values{
		"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")},
		"redirect_uri": {o.cfg.AgentRedirect}, "code_verifier": {verifier},
		"client_assertion_type": {assertionTypeJWT}, "client_assertion": {ca},
	}, &tok); err != nil {
		return "", fmt.Errorf("code exchange: %w", err)
	}
	if tok.IDToken == "" {
		return "", errors.New("no id_token in the code exchange")
	}
	return tok.IDToken, nil
}

// idJAG exchanges the user's ID token for an ID-JAG audienced to AuthPlane.
func (o *oktaClient) idJAG(idToken string) (string, error) {
	ca, err := o.clientAssertion()
	if err != nil {
		return "", err
	}
	var tok struct {
		AccessToken     string `json:"access_token"`
		IssuedTokenType string `json:"issued_token_type"`
	}
	if err := postForm(o.tokenURL(), url.Values{
		"grant_type": {grantTokenExchange}, "requested_token_type": {tokenTypeIDJAG},
		"subject_token": {idToken}, "subject_token_type": {tokenTypeIDToken},
		"audience": {o.cfg.AuthPlaneIssuer}, "scope": {o.cfg.Scope},
		"client_assertion_type": {assertionTypeJWT}, "client_assertion": {ca},
	}, &tok); err != nil {
		return "", err
	}
	if tok.IssuedTokenType != tokenTypeIDJAG || tok.AccessToken == "" {
		return "", fmt.Errorf("unexpected issued_token_type %q", tok.IssuedTokenType)
	}
	return tok.AccessToken, nil
}

// ---------------------------------------------------------------- AuthPlane

func redeem(cfg config, assertion, clientID, secret string) (int, map[string]any) {
	form := url.Values{
		"grant_type": {grantJWTBearer}, "assertion": {assertion},
		"client_id": {clientID}, "client_secret": {secret},
	}
	resp, err := send(http.MethodPost, cfg.AuthPlaneURL+"/oauth/token", formType, strings.NewReader(form.Encode()), nil)
	if err != nil {
		return 0, map[string]any{"error": err.Error()}
	}
	defer func() { _ = resp.Body.Close() }()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func introspect(cfg config, tok, clientID, secret string) map[string]any {
	form := url.Values{"token": {tok}, "client_id": {clientID}, "client_secret": {secret}}
	resp, err := send(http.MethodPost, cfg.AuthPlaneURL+"/oauth/introspect", formType, strings.NewReader(form.Encode()), nil)
	out := map[string]any{}
	if err != nil {
		return out
	}
	defer func() { _ = resp.Body.Close() }()
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out
}

func admin(cfg config, method, path string, in, out any) error {
	b, _ := json.Marshal(in)
	return call(method, cfg.AdminURL+path, "application/json", bytes.NewReader(b),
		map[string]string{"Authorization": "Bearer " + cfg.AdminKey}, out)
}

// ---------------------------------------------------------------- helpers

const formType = "application/x-www-form-urlencoded"

// send makes one request with a timeout. The URLs come from the operator's
// own environment (their Okta org and their Authplane), never from input.
func send(method, u, contentType string, body io.Reader, headers map[string]string) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		cancel()
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	resp.Body = cancelOnClose{resp.Body, cancel}
	return resp, nil
}

// roundTrip makes one request without following redirects.
func roundTrip(method, u string) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		cancel()
		return nil, err
	}
	resp.Body = cancelOnClose{resp.Body, cancel}
	return resp, nil
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

// call sends one request and decodes its JSON answer into out.
func call(method, u, contentType string, body io.Reader, headers map[string]string, out any) error {
	resp, err := send(method, u, contentType, body, headers)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		var e map[string]any
		_ = json.Unmarshal(b, &e)
		// Only error fields; never echo a body that might hold a token.
		msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
		for _, k := range []string{"error", "error_description", "errorSummary"} {
			if v, ok := e[k].(string); ok && v != "" {
				msg += " " + v
			}
		}
		return errors.New(msg)
	}
	return json.Unmarshal(b, out)
}

func postForm(u string, form url.Values, out any) error {
	return call(http.MethodPost, u, formType, strings.NewReader(form.Encode()), nil, out)
}

// peek decodes a JWT's header and claims without verifying it (only to
// report what Okta and AuthPlane sent; AuthPlane does the verifying).
func peek(tok string) (map[string]any, map[string]any) {
	parts := strings.Split(tok, ".")
	h, c := map[string]any{}, map[string]any{}
	if len(parts) != 3 {
		return h, c
	}
	if b, err := base64.RawURLEncoding.DecodeString(parts[0]); err == nil {
		_ = json.Unmarshal(b, &h)
	}
	if b, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
		_ = json.Unmarshal(b, &c)
	}
	return h, c
}

func tamper(tok string) string {
	parts := strings.Split(tok, ".")
	sig := []byte(parts[2])
	if sig[0] == 'A' {
		sig[0] = 'B'
	} else {
		sig[0] = 'A'
	}
	return parts[0] + "." + parts[1] + "." + string(sig)
}

func hasScope(v any, want string) bool {
	s, _ := v.(string)
	have := map[string]bool{}
	for _, f := range strings.Fields(s) {
		have[f] = true
	}
	for _, w := range strings.Fields(want) {
		if !have[w] {
			return false
		}
	}
	return true
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}

func loadKey(path string) (crypto.Signer, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the operator names their own key file
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("agent key: no PEM block")
	}
	if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
	}
	if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	return nil, errors.New("agent key: not a PKCS#8, EC or PKCS#1 private key")
}

func saveState(cfg config, st state) error {
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	return os.WriteFile(filepath.Join(cfg.StateDir, "state.json"), b, 0o600)
}

func loadState(cfg config) (state, error) {
	var st state
	b, err := os.ReadFile(filepath.Join(cfg.StateDir, "state.json"))
	if err != nil {
		return st, fmt.Errorf("no state: run setup first (%w)", err)
	}
	return st, json.Unmarshal(b, &st)
}
