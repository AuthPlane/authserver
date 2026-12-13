package brokerproto

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/authplane/authserver/internal/ssrf"
)

func get(t *testing.T, c *http.Client, url string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := c.Do(req)
	if resp != nil {
		t.Cleanup(func() { _ = resp.Body.Close() })
	}
	return resp, err
}

// NewHTTPClient is the client every Broker provider call goes through. By
// default it refuses a provider on loopback at dial time; with
// connect.allow_private_addresses it reaches it; link-local stays refused
// either way.
func TestNewHTTPClient_PrivateAddresses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	if _, err := get(t, NewHTTPClient(false), srv.URL); !errors.Is(err, ssrf.ErrBlockedPrivateIP) { //nolint:bodyclose // closed by get's cleanup
		t.Fatalf("default client to %s: err = %v, want ErrBlockedPrivateIP", srv.URL, err)
	}

	resp, err := get(t, NewHTTPClient(true), srv.URL) //nolint:bodyclose // closed by get's cleanup
	if err != nil {
		t.Fatalf("allow-private client to %s: %v", srv.URL, err)
	}
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", resp.StatusCode)
	}

	for _, tc := range []struct {
		allow bool
		want  error
	}{{false, ssrf.ErrBlockedPrivateIP}, {true, ssrf.ErrBlockedLinkLocal}} {
		if _, err := get(t, NewHTTPClient(tc.allow), "http://169.254.169.254/latest/meta-data/"); !errors.Is(err, tc.want) { //nolint:bodyclose // closed by get's cleanup
			t.Fatalf("allowPrivate=%v: metadata address: err = %v, want %v", tc.allow, err, tc.want)
		}
	}
}

// Token and revoke endpoints have no reason to redirect; following one would
// skip the per-hop address check.
func TestNewHTTPClient_DoesNotFollowRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/", http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	resp, err := get(t, NewHTTPClient(true), srv.URL) //nolint:bodyclose // closed by get's cleanup
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want the 302 itself", resp.StatusCode)
	}
}
