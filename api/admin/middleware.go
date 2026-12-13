package admin

import (
	"context"
	"crypto/subtle"
	"net/http"
	"strings"
	"time"
)

// AuthWrapper wraps an HTTP handler with an auth gate. *apiKeyMiddleware
// satisfies it; an alternative strategy can be injected via OptionalDeps.Auth.
type AuthWrapper interface {
	Wrap(http.Handler) http.Handler
}

// apiKeyMiddleware validates the API key on every request.
type apiKeyMiddleware struct {
	key []byte
}

func newAPIKeyMiddleware(key string) *apiKeyMiddleware {
	return &apiKeyMiddleware{key: []byte(key)}
}

// Wrap returns a handler that requires a valid API key.
func (m *apiKeyMiddleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reject all requests when no API key is configured.
		if len(m.key) == 0 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="admin"`)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized","error_description":"admin API key not configured"}`))
			return
		}

		token := extractBearerToken(r)
		if token == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="admin"`)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized","error_description":"missing API key"}`))
			return
		}

		if subtle.ConstantTimeCompare(m.key, []byte(token)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="admin"`)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized","error_description":"invalid API key"}`))
			return
		}

		next.ServeHTTP(w, r)
	})
}

func extractBearerToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return ""
	}
	return auth[7:]
}

// adminMutationTimeout bounds an authenticated admin request that changes
// state, once it no longer inherits the client's cancellation. The admin
// server's adminReadTimeout keeps at least half of it for the work itself.
const (
	adminMutationTimeout = time.Minute
	adminReadTimeout     = 30 * time.Second
	adminIdleTimeout     = 120 * time.Second // when admin.idle_timeout is not set
)

// detachedMutations runs every authenticated request that may change state
// on a context the client cannot cancel. A client that disconnects while a
// change is being written must not leave it committed but unrecorded: a
// store reports a write whose context was canceled as failed even when the
// database had committed it (the commit acknowledgement is never read), and
// the service then skips its audit row. Reads keep the request's context.
type detachedMutations struct {
	inner AuthWrapper
}

// Wrap authenticates with the inner wrapper first, so an unauthenticated
// request is never detached.
func (d detachedMutations) Wrap(next http.Handler) http.Handler {
	return d.inner.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), adminMutationTimeout)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	}))
}
