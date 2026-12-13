package services

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"

	"github.com/authplane/authserver/internal/domain/user"
	"github.com/authplane/authserver/internal/ports/output"
)

// UpstreamBindingKey is the runtime_settings key that records which upstream
// identity provider this database's federated users came from.
const UpstreamBindingKey = "oidc.upstream_binding"

// UpstreamBindingDocs is the guide section that explains a refused switch.
const UpstreamBindingDocs = "docs/guides/federation/oidc.md#changing-the-upstream-provider"

// FederatedUserCounter counts the users of one provider.
type FederatedUserCounter interface {
	CountByProvider(ctx context.Context, provider user.Provider) (int, error)
}

// UpstreamBinding identifies the upstream a database is tied to. Federated
// users are keyed by provider "oidc" and the upstream subject only, so a
// different upstream would either sign nobody in or bind strangers to
// existing accounts.
//
//   - oidc:   "oidc|<issuer>" (the issuer exactly as configured).
//   - oauth2: "oauth2|<scheme://host[:port] of userinfo_endpoint>|<client_id>".
//     The path is left out so a provider API version bump is not a change;
//     the client id is kept because some providers (Facebook) issue
//     app-scoped user ids, so a new app re-keys every user.
func UpstreamBinding(cfg output.OIDCConfig) string {
	if cfg.Protocol != "oauth2" {
		return "oidc|" + cfg.Issuer
	}
	origin := cfg.UserinfoEndpoint
	if u, err := url.Parse(cfg.UserinfoEndpoint); err == nil && u.Host != "" {
		host := strings.ToLower(u.Hostname())
		if p := u.Port(); p != "" && (u.Scheme != "https" || p != "443") && (u.Scheme != "http" || p != "80") {
			host = net.JoinHostPort(host, p)
		}
		origin = strings.ToLower(u.Scheme) + "://" + host
	}
	return "oauth2|" + origin + "|" + cfg.ClientID
}

// UpstreamBindingState is what the stored binding and the database hold.
type UpstreamBindingState struct {
	Stored         string // "" when nothing is stored yet
	Configured     string
	FederatedUsers int
}

// Changed reports whether a binding is stored and differs from the config.
func (s UpstreamBindingState) Changed() bool {
	return s.Stored != "" && s.Stored != s.Configured
}

// ReadUpstreamBinding reads the stored binding and counts federated users.
func ReadUpstreamBinding(ctx context.Context, settings output.RuntimeSettingsStore, users FederatedUserCounter, configured string) (UpstreamBindingState, error) {
	st := UpstreamBindingState{Configured: configured}
	stored, err := settings.Get(ctx, UpstreamBindingKey)
	if err != nil {
		return st, fmt.Errorf("read %s: %w", UpstreamBindingKey, err)
	}
	st.Stored = stored
	n, err := users.CountByProvider(ctx, user.ProviderOIDC)
	if err != nil {
		return st, fmt.Errorf("count federated users: %w", err)
	}
	st.FederatedUsers = n
	return st, nil
}

// CheckUpstreamBinding runs at startup with OIDC enabled. It stores the
// configured binding when none is stored or when the database has no
// federated users, and refuses (returns an error) when the configured
// upstream differs from the stored one and federated users exist. Any store
// error refuses too (fail closed).
func CheckUpstreamBinding(ctx context.Context, settings output.RuntimeSettingsStore, users FederatedUserCounter, configured string, logger *slog.Logger) error {
	st, err := ReadUpstreamBinding(ctx, settings, users, configured)
	if err != nil {
		return fmt.Errorf("check upstream identity provider: %w", err)
	}
	switch {
	case st.Stored == st.Configured:
		return nil
	case st.Stored == "" && st.FederatedUsers > 0:
		// An upgrade from a release without this check: the running config is
		// taken as the one the users came from (accepted by the spec, A28).
		logger.WarnContext(ctx, "OIDC upstream binding recorded for existing federated users; make sure this is the upstream they signed in with",
			"binding", st.Configured, "federated_users", st.FederatedUsers, "docs", UpstreamBindingDocs)
	case st.Stored == "":
		logger.InfoContext(ctx, "OIDC upstream binding recorded", "binding", st.Configured)
	case st.FederatedUsers == 0:
		logger.InfoContext(ctx, "OIDC upstream changed; no federated users, binding updated",
			"old_binding", st.Stored, "new_binding", st.Configured)
	default:
		return fmt.Errorf("the configured upstream identity provider (%s) differs from the one this database's %d federated user(s) signed in with (%s); "+
			"only one upstream is supported and users are keyed by its subject, so switching would lock them out or bind accounts to the wrong people. "+
			"See %s. If it is the same provider under a new address, run `authserver oidc rebind --confirm`",
			st.Configured, st.FederatedUsers, st.Stored, UpstreamBindingDocs)
	}
	if err := settings.Set(ctx, UpstreamBindingKey, st.Configured); err != nil {
		return fmt.Errorf("check upstream identity provider: store %s: %w", UpstreamBindingKey, err)
	}
	return nil
}
