package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/authplane/authserver/internal/config"
	"github.com/authplane/authserver/internal/observability"
)

// An authenticated request that may change state runs on a context the
// client cannot cancel, bounded by its own deadline; a read keeps the
// request's context; an unauthenticated request never reaches the handler.
func TestDetachedMutations(t *testing.T) {
	var sawErr error
	var sawDeadline, reached bool
	h := detachedMutations{inner: newAPIKeyMiddleware("the-key")}.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		sawErr = r.Context().Err()
		_, sawDeadline = r.Context().Deadline()
		w.WriteHeader(http.StatusNoContent)
	}))
	serve := func(method, key string) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // the client is gone
		req := httptest.NewRequestWithContext(ctx, method, "/admin/clients/c1", nil)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		reached, sawErr, sawDeadline = false, nil, false
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	for _, m := range []string{http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete} {
		serve(m, "the-key")
		if !reached || sawErr != nil || !sawDeadline {
			t.Errorf("%s: reached=%t ctx.Err=%v deadline=%t, want a live context with a deadline", m, reached, sawErr, sawDeadline)
		}
	}
	serve(http.MethodGet, "the-key")
	if !reached || sawErr == nil {
		t.Errorf("GET: reached=%t ctx.Err=%v, want the request's canceled context", reached, sawErr)
	}
	serve(http.MethodPost, "wrong")
	if reached {
		t.Error("an unauthenticated POST reached the handler")
	}
}

// The admin server bounds how long a request body may take to arrive well
// under the mutation deadline, so a client pacing its body cannot choose the
// moment the deadline cancels the write.
func TestNewServer_ReadTimeoutIsUnderTheMutationDeadline(t *testing.T) {
	s, err := NewServer(context.Background(), config.AdminConfig{Address: ":0", APIKey: "k"}, nil, observability.NewNoop(), OptionalDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if rt := s.srv.ReadTimeout; rt <= 0 || rt > adminMutationTimeout/2 {
		t.Errorf("ReadTimeout = %v, want set and at most half of %v", rt, adminMutationTimeout)
	}
	// Left at zero, IdleTimeout would fall back to ReadTimeout and drop
	// keep-alive connections sooner than the proxies in front reuse them.
	if it := s.srv.IdleTimeout; it < 2*time.Minute {
		t.Errorf("IdleTimeout = %v, want at least 2m", it)
	}
}

// The configured admin idle timeout wins over the default.
func TestNewServer_IdleTimeoutIsConfigurable(t *testing.T) {
	s, err := NewServer(context.Background(), config.AdminConfig{Address: ":0", APIKey: "k", IdleTimeout: 15 * time.Minute}, nil, observability.NewNoop(), OptionalDeps{})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if s.srv.IdleTimeout != 15*time.Minute {
		t.Errorf("IdleTimeout = %v, want the configured 15m", s.srv.IdleTimeout)
	}
}
