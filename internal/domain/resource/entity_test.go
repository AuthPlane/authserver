package resource_test

import (
	"testing"

	"github.com/authplane/authserver/internal/domain/resource"
)

func TestScope_UpstreamName(t *testing.T) {
	if got := (resource.Scope{Name: "repos.read", Upstream: "repo"}).UpstreamName(); got != "repo" {
		t.Errorf("with Upstream: got %q, want repo", got)
	}
	if got := (resource.Scope{Name: "gist"}).UpstreamName(); got != "gist" {
		t.Errorf("without Upstream: got %q, want the name, gist", got)
	}
}
