//go:build e2e

package scenarios

import (
	"net/http"
	"strings"
	"testing"

	"github.com/authplane/authserver/e2e"
)

// A Broker provider on a private network (a GitLab or internal OAuth server
// the company hosts itself). The harness wires the Broker adapters exactly as
// serve does (BrokerSSRFGuard), and the mock provider listens on 127.0.0.1.
//
// With connect.allow_private_addresses on, a signed-in user connects at
// /connect/{provider} and a later token exchange for the Broker resource
// returns the provider's access token. With it off (the default), the
// connect callback is refused and no grant is stored, so the exchange still
// asks for consent.

type privateProviderSetup struct {
	h           *e2e.TestHarness
	mcpClientID string
	mcpSecret   string
	userToken   string
}

func setupPrivateProvider(t *testing.T, allowPrivate bool, email, mcpSlug string) privateProviderSetup {
	t.Helper()
	h, servers := e2e.SetupE2E(t, e2e.HarnessConfig{
		EnableAdminAPI:               true,
		EnableTokenExchange:          true,
		TokenExchangeMaxChainDepth:   5,
		BrokerSSRFGuard:              true,
		ConnectAllowPrivateAddresses: allowPrivate,
		Connectors: []e2e.ConnectorConfig{{
			Service:      "gitlab",
			Scopes:       []string{"read_repository"},
			AccessToken:  "glpat_private_network",
			RefreshToken: "glpat_private_network",
			ExpiresIn:    3600,
		}},
	}, []string{"tools/echo"})
	rs := servers[0]
	h.RegisterScope(rs.URI, "tools/echo", "Echo tool")
	h.CreateUser(email, "password123")

	webAppClientID := h.AdminCreatePublicClient(mcpSlug+" webapp", []string{"authorization_code"}, "tools/echo read_repository", nil)
	mcpClientID, mcpSecret := h.AdminCreateConfidentialClient(mcpSlug+" mcp", []string{"urn:ietf:params:oauth:grant-type:token-exchange"}, "tools/echo")
	tokens := e2e.NewMCPClient(t, h, rs, webAppClientID, "http://localhost:9999/callback").
		FullFlow(email, "password123", "tools/echo", true)

	mockBase := h.MockUpstreamURL("gitlab")
	if !strings.Contains(mockBase, "127.0.0.1") && !strings.Contains(mockBase, "localhost") {
		t.Fatalf("mock provider at %s is not on loopback; the scenario needs a private address", mockBase)
	}
	h.AdminCreateBrokerProvider(e2e.CreateBrokerProviderSpec{
		Slug:        "gitlab",
		DisplayName: "gitlab",
		Protocol:    "oauth",
		ConfigData: map[string]any{
			"client_id":         "mock-client-id",
			"client_secret_ref": "CONNECTOR_E2E_MOCK_SECRET",
			"authorize_url":     mockBase + "/authorize",
			"token_url":         mockBase + "/token",
			"response_format":   "standard",
		},
	})
	h.AdminCreateResource(e2e.CreateResourceSpec{
		Slug:               "gitlab",
		URI:                "https://gitlab.internal.test",
		BackendKind:        "broker",
		BrokerProviderSlug: "gitlab",
		DisplayName:        "gitlab",
		Scopes:             []e2e.AdminScope{{Name: "read_repository", Upstream: "read_repository"}},
	})
	h.AdminCreateResource(e2e.CreateResourceSpec{
		Slug:        mcpSlug,
		URI:         "https://" + mcpSlug + ".test",
		BackendKind: "mint",
		DisplayName: "mcp:" + mcpSlug,
		Scopes:      []e2e.AdminScope{{Name: "tools/echo"}, {Name: "read_repository"}},
		Policy:      &e2e.AdminPolicy{Runtime: e2e.AdminRuntimePolicy{ClientIDs: []string{mcpClientID}}},
	})
	h.AdminCreateFrontingLink(e2e.CreateFrontingLinkSpec{
		Source:   "mcp-0",
		Target:   "gitlab",
		ScopeMap: map[string][]string{"tools/echo": {"read_repository"}},
	})
	h.AdminAddAllowedClient("gitlab", mcpClientID)
	attestation := []string{"tools/echo", "read_repository"}
	h.RunFlowC1Consent(email, "password123", webAppClientID, "http://localhost:9999/callback",
		mcpSlug, attestation, attestation)

	return privateProviderSetup{h: h, mcpClientID: mcpClientID, mcpSecret: mcpSecret, userToken: tokens.AccessToken}
}

func TestConnectPrivateProvider_AllowedWithSetting(t *testing.T) {
	s := setupPrivateProvider(t, true, "carol@example.com", "mcp-private-on-0001")

	if status, body := s.h.RunFlowConnectCallback("carol@example.com", "password123", "gitlab"); status != http.StatusFound {
		t.Fatalf("connect callback with connect.allow_private_addresses: status %d, want 302; body=%s", status, body)
	}

	resp := s.h.TokenExchangeWithResource(s.mcpClientID, s.mcpSecret,
		s.userToken, tokenTypeAccessToken, "read_repository", "gitlab")
	if resp.AccessToken != "glpat_private_network" {
		t.Errorf("access_token = %q, want the provider's token glpat_private_network", resp.AccessToken)
	}
	if resp.Scope != "read_repository" {
		t.Errorf("scope = %q, want read_repository", resp.Scope)
	}
}

func TestConnectPrivateProvider_RefusedByDefault(t *testing.T) {
	s := setupPrivateProvider(t, false, "dave@example.com", "mcp-private-off-0002")

	status, body := s.h.RunFlowConnectCallback("dave@example.com", "password123", "gitlab")
	if status == http.StatusFound {
		t.Fatalf("connect callback to a loopback provider without the setting succeeded; body=%s", body)
	}
	if strings.Contains(body, "glpat_private_network") {
		t.Fatalf("callback error page leaks the provider token: %s", body)
	}

	// Nothing was stored: the exchange still asks the user to connect.
	oe := s.h.TokenExchangeWithResourceExpectError(s.mcpClientID, s.mcpSecret,
		s.userToken, tokenTypeAccessToken, "read_repository", "gitlab")
	if oe.Error != "consent_required" {
		t.Errorf("error = %q, want consent_required (no grant stored)", oe.Error)
	}
}
