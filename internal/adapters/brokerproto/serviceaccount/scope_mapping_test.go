package serviceaccount

import (
	"slices"
	"testing"

	"github.com/authplane/authserver/internal/domain/resource"
)

// A scope with no Upstream goes into the assertion under its own name;
// unknown scopes are dropped.
func TestMapScopes_EmptyUpstreamPassesThrough(t *testing.T) {
	r := &resource.Resource{Scopes: []resource.Scope{
		{Name: "calendar:read", Upstream: "https://www.googleapis.com/auth/calendar.readonly"},
		{Name: "gist"},
	}}
	got := mapScopes(r, []string{"calendar:read", "gist", "unknown"})
	want := []string{"https://www.googleapis.com/auth/calendar.readonly", "gist"}
	if !slices.Equal(got, want) {
		t.Errorf("mapScopes = %v, want %v", got, want)
	}
}
