package connectionapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/authplane/authserver/internal/domain"
	"github.com/authplane/authserver/internal/observability"
)

// A callback whose pending resource does not belong to the provider is a
// bad request, not a server fault.
func TestHandleCallbackError_InvalidTargetIsBadRequest(t *testing.T) {
	h := &handler{obs: observability.NewNoop()}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/connect/gcal/callback?code=c&state=s", nil)
	rec := httptest.NewRecorder()

	h.handleCallbackError(rec, req, fmt.Errorf("%w: pending resource is not backed by provider", domain.ErrInvalidTarget))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

// A signed-out user on /connect is sent to sign in with the parameter the
// login page reads (redirect), query-escaped so the connect URL's own query
// survives the round trip. It used to send ?next=, which login ignores, so
// the user landed on the default page after signing in.
func TestHandleConnect_SignedOut_RedirectsToLoginWithRedirectParam(t *testing.T) {
	h := &handler{obs: observability.NewNoop()}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet,
		"/connect/gcal?return_url=https%3A%2F%2Fapp.example.com%2Fdone&resource=cal", nil)
	req.SetPathValue("provider", "gcal")
	rec := httptest.NewRecorder()

	h.handleConnect(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusFound)
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse Location: %v", err)
	}
	if loc.Path != "/login" {
		t.Fatalf("Location path = %q, want /login", loc.Path)
	}
	want := "/connect/gcal?return_url=https%3A%2F%2Fapp.example.com%2Fdone&resource=cal"
	if got := loc.Query().Get("redirect"); got != want {
		t.Errorf("redirect = %q, want %q", got, want)
	}
}
