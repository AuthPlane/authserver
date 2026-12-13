//go:build e2e

package scenarios

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/authplane/authserver/e2e"
)

// Plain OAuth 2.0 upstream login (oidc.protocol: oauth2) against a
// Facebook-shaped provider (e2e.MockFacebook), through the production OIDC
// adapter, facade and callback handler. Test names carry the
// acceptance ids of the plain OAuth 2.0 login spec.

type fbFixture struct {
	h     *e2e.TestHarness
	fb    *e2e.MockFacebook
	agent string
}

const fbSubject = "10229876543210123"

func newFBFixture(t *testing.T, proof bool) *fbFixture {
	t.Helper()
	fb := e2e.NewMockFacebook(t, "123456789012345", "fb-app-secret-e2e")
	if proof {
		fb.RequireProof(true)
	}
	h, _ := e2e.SetupE2E(t, e2e.HarnessConfig{EnableAdminAPI: true, OAuth2: fb, OAuth2AppsecretProof: proof}, []string{"tools/echo"})
	f := &fbFixture{h: h, fb: fb}
	f.agent = h.AdminCreatePublicClient("fb-agent", []string{"authorization_code"}, "tools/echo", []string{topoRedirect})
	return f
}

// startAndAuthorize runs /oidc/start and the provider's dialog on c and
// returns the callback URL the provider redirected to (not yet fetched).
func (f *fbFixture) startAndAuthorize(t *testing.T, c *http.Client, redirect string) string {
	t.Helper()
	start, err := c.Get(f.h.Issuer + "/oidc/start?redirect=" + url.QueryEscape(redirect))
	if err != nil {
		t.Fatalf("GET /oidc/start: %v", err)
	}
	start.Body.Close()
	if start.StatusCode != http.StatusFound && start.StatusCode != http.StatusSeeOther {
		t.Fatalf("/oidc/start: status %d", start.StatusCode)
	}
	dialog, err := c.Get(start.Header.Get("Location"))
	if err != nil {
		t.Fatalf("GET dialog: %v", err)
	}
	dialog.Body.Close()
	cb := dialog.Header.Get("Location")
	if cb == "" {
		t.Fatalf("dialog refused AuthPlane's authorize request (status %d)", dialog.StatusCode)
	}
	return cb
}

func (f *fbFixture) callback(t *testing.T, c *http.Client, cb string) int {
	t.Helper()
	resp, err := c.Get(cb)
	if err != nil {
		t.Fatalf("GET /oidc/callback: %v", err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (f *fbFixture) signIn(t *testing.T, c *http.Client) int {
	t.Helper()
	return f.callback(t, c, f.startAndAuthorize(t, c, "/"))
}

func TestOAuth2Login_A12_ProvisionAndFindAgain(t *testing.T) {
	t.Parallel()
	f := newFBFixture(t, true)
	c := f.h.NewClient()
	_, ch := topoPKCE()
	params := topoAuthorizeParams(f.agent, topoRedirect, "mcp-0", "tools/echo", ch, "S256")
	first := f.h.Authorize(c, params)
	if !first.NeedsLogin {
		t.Fatalf("expected a login redirect, got %+v", first)
	}
	resume := extractRedirectParam(first.Location)
	cb := f.startAndAuthorize(t, c, resume)
	if st := f.callback(t, c, cb); st != http.StatusSeeOther {
		t.Fatalf("callback status %d, want 303", st)
	}
	u := f.h.FederatedUser(fbSubject)
	if u == nil {
		t.Fatal("no user provisioned for the Facebook id")
	}
	if u.Name != "Ana Ruiz" || u.Email != "ana@example.com" {
		t.Fatalf("user = %+v", u)
	}
	// The OAuth flow continues: the session resumes the agent's /authorize.
	if res := f.h.Authorize(c, params); res.NeedsLogin {
		t.Fatal("no session after a successful Facebook sign-in")
	}
	users := f.h.UserCount()
	c2 := f.h.NewClient()
	if st := f.signIn(t, c2); st != http.StatusSeeOther {
		t.Fatalf("second sign-in status %d", st)
	}
	if f.h.UserCount() != users || f.h.FederatedUser(fbSubject).ID != u.ID {
		t.Fatal("second sign-in created another user")
	}

	// A10: what the dialog received.
	q := f.fb.AuthorizeRequests()[0]
	if q.Get("scope") != "email public_profile" || q.Has("nonce") || q.Has("connector_id") || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("authorize request = %v", q)
	}
}

func TestOAuth2Login_A8_ProofRequired(t *testing.T) {
	t.Parallel()
	// Provider requires the proof, AuthPlane does not send it.
	fb := e2e.NewMockFacebook(t, "123456789012345", "fb-app-secret-e2e")
	fb.RequireProof(true)
	h, _ := e2e.SetupE2E(t, e2e.HarnessConfig{OAuth2: fb}, []string{"tools/echo"})
	f := &fbFixture{h: h, fb: fb}
	if st := f.signIn(t, h.NewClient()); st != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", st)
	}
	if h.FederatedUser(fbSubject) != nil {
		t.Fatal("user created")
	}
}

func TestOAuth2Login_A17_EmailCollision(t *testing.T) {
	t.Parallel()
	f := newFBFixture(t, true)
	localID := f.h.CreateUser("ana@example.com", "local-password-123!")
	if st := f.signIn(t, f.h.NewClient()); st == http.StatusSeeOther {
		t.Fatal("Facebook user signed in over a local account's email")
	}
	if f.h.FederatedUser(fbSubject) != nil {
		t.Fatal("federated user created with a local account's email")
	}
	if localID == "" {
		t.Fatal("local user not created")
	}
}

func TestOAuth2Login_A21_CodeInjectionRefused(t *testing.T) {
	t.Parallel()
	f := newFBFixture(t, true)
	victim := f.h.NewClient()
	victimCB := f.startAndAuthorize(t, victim, "/")
	victimCode := queryOf(t, victimCB).Get("code")

	attacker := f.h.NewClient()
	attackerCB := f.startAndAuthorize(t, attacker, "/")
	u, _ := url.Parse(attackerCB)
	q := u.Query()
	q.Set("code", victimCode)
	u.RawQuery = q.Encode()
	before := f.fb.TokenCalls()
	if st := f.callback(t, attacker, u.String()); st != http.StatusUnauthorized {
		t.Fatalf("injected code: status %d, want 401", st)
	}
	if f.fb.TokenCalls() != before+1 {
		t.Fatal("the token endpoint was not asked (the refusal must come from PKCE)")
	}
	if f.h.FederatedUser(fbSubject) != nil {
		t.Fatal("a user was signed in with an injected code")
	}

	// A leaked callback URL replayed from another browser, with a cookie
	// built from what the URL shows, is refused before any token request.
	leaked := f.startAndAuthorize(t, f.h.NewClient(), "/")
	thief := f.h.NewClient()
	issuer, _ := url.Parse(f.h.Issuer)
	state := queryOf(t, leaked).Get("state")
	for _, name := range []string{"authserver_oidc_state", "__Host-authserver_oidc_state"} {
		thief.Jar.SetCookies(issuer, []*http.Cookie{{Name: name, Value: state, Path: "/"}})
	}
	before = f.fb.TokenCalls()
	if st := f.callback(t, thief, leaked); st != http.StatusBadRequest {
		t.Fatalf("replayed leaked URL: status %d, want 400", st)
	}
	if f.fb.TokenCalls() != before {
		t.Fatal("a token request was sent for a replayed URL")
	}
}

func TestOAuth2Login_A22_CallbackReplayRefused(t *testing.T) {
	t.Parallel()
	f := newFBFixture(t, true)
	c := f.h.NewClient()
	cb := f.startAndAuthorize(t, c, "/")
	if st := f.callback(t, c, cb); st != http.StatusSeeOther {
		t.Fatalf("first callback %d", st)
	}
	before := f.fb.TokenCalls()
	if st := f.callback(t, c, cb); st != http.StatusBadRequest {
		t.Fatalf("replayed callback: status %d, want 400", st)
	}
	if f.fb.TokenCalls() != before {
		t.Fatal("replayed callback reached the token endpoint")
	}
}

func repoFile(t *testing.T, rel string) string {
	t.Helper()
	_, here, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(here), "..", "..", rel)
}

func compileSchema(t *testing.T, name string) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	s, err := c.Compile(repoFile(t, "testdata/schema/"+name))
	if err != nil {
		t.Fatalf("compile %s: %v", name, err)
	}
	return s
}

func schemaValid(t *testing.T, s *jsonschema.Schema, body []byte) error {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		return err
	}
	return s.Validate(v)
}

// A23: every token response and /me body the AS read validates against the
// project schemas, and every file of the bad corpus is refused with 401.
func TestOAuth2Login_A23_SchemasAndBadCorpus(t *testing.T) {
	t.Parallel()
	tokenSchema := compileSchema(t, "oauth2-token-response.schema.json")
	userSchema := compileSchema(t, "graph-user.schema.json")

	f := newFBFixture(t, true)
	if st := f.signIn(t, f.h.NewClient()); st != http.StatusSeeOther {
		t.Fatalf("sign-in status %d", st)
	}
	counts := map[string]int{}
	for _, r := range f.fb.ServedResponses() {
		if r.Status != http.StatusOK {
			continue
		}
		s := map[string]*jsonschema.Schema{"token": tokenSchema, "me": userSchema}[r.Kind]
		if err := schemaValid(t, s, r.Body); err != nil {
			t.Errorf("%s body %s fails its schema: %v", r.Kind, r.Body, err)
		}
		counts[r.Kind]++
	}
	if counts["token"] == 0 || counts["me"] == 0 {
		t.Fatalf("validated %v; the run must check at least one of each", counts)
	}

	for _, set := range []struct {
		dir    string
		schema *jsonschema.Schema
		token  bool
	}{{"testdata/bad/oauth2-token", tokenSchema, true}, {"testdata/bad/graph-user", userSchema, false}} {
		files, err := filepath.Glob(filepath.Join(repoFile(t, set.dir), "*.json"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no bad corpus in %s", set.dir)
		}
		for _, file := range files {
			body, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			// A JSON Schema cannot see a duplicate member name; those files
			// only have to be refused by AuthPlane.
			if !strings.HasPrefix(filepath.Base(file), "duplicate-") && schemaValid(t, set.schema, body) == nil {
				t.Errorf("%s passes its schema", file)
			}
			bf := newFBFixture(t, true)
			usersBefore := bf.h.UserCount()
			if set.token {
				bf.fb.SetNextTokenBody(strings.TrimSpace(string(body)))
			} else {
				bf.fb.SetMe(strings.TrimSpace(string(body)))
			}
			if st := bf.signIn(t, bf.h.NewClient()); st != http.StatusUnauthorized {
				t.Errorf("%s: callback status %d, want 401", filepath.Base(file), st)
			}
			if bf.h.UserCount() != usersBefore {
				var b []byte
				b, _ = json.Marshal(bf.h.FederatedUser(fbSubject))
				t.Errorf("%s: a user was created: %s", filepath.Base(file), b)
			}
		}
	}
}
