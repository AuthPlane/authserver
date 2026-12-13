package admin_test

import (
	"net/http"
	"testing"
)

// A huge limit on the client and token lists used to reach
// make([]TokenView, 0, limit) and kill the process with an unrecoverable
// out-of-memory. Every list now refuses a limit above 500 and a negative
// offset with a 400, and keeps the old default for a missing limit.
func TestAdminHandler_ListPages_RefuseUnboundedLimit(t *testing.T) {
	env := newAdminTestServer(t)
	u := createTestUser(t, env.stores.Stores)

	paths := []string{
		"/admin/tokens",
		"/admin/clients",
		"/admin/users/" + u.ID + "/tokens",
	}
	for _, p := range paths {
		for _, tc := range []struct {
			query string
			want  int
		}{
			{"?limit=100000000000", http.StatusBadRequest},
			{"?limit=501", http.StatusBadRequest},
			{"?offset=-1", http.StatusBadRequest},
			{"?offset=abc", http.StatusBadRequest},
			{"?limit=500", http.StatusOK},
			{"?limit=0", http.StatusOK},
			{"", http.StatusOK},
		} {
			resp := env.doRequest(t, "GET", p+tc.query, nil)
			_ = resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Errorf("GET %s%s: status %d, want %d", p, tc.query, resp.StatusCode, tc.want)
			}
		}
	}
}
