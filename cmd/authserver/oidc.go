package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/authplane/authserver/internal/adapters/storage"
	"github.com/authplane/authserver/internal/config"
	"github.com/authplane/authserver/internal/observability"
	"github.com/authplane/authserver/internal/ports/output"
	"github.com/authplane/authserver/internal/services"
)

var oidcRebindConfirm bool

var oidcCmd = &cobra.Command{
	Use:   "oidc",
	Short: "Upstream identity provider maintenance",
}

var oidcRebindCmd = &cobra.Command{
	Use:   "rebind",
	Short: "Tie the database to the configured upstream identity provider",
	Long: `Records the configured upstream identity provider as the one this
database's federated users belong to, so the server starts after the upstream
changed.

Only one upstream is supported and federated users are keyed by its subject.
Use this only when the provider is the same one under a new address (for
example a new issuer URL) and keeps issuing the same subjects. For a
different provider, delete the federated users or use a new database instead.

Without --confirm it prints the stored and configured upstream and the number
of federated users, and changes nothing.`,
	Example: `  authserver oidc rebind
  authserver oidc rebind --confirm`,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := loadConfig()
		if err != nil {
			return fmt.Errorf("load config: %w", err)
		}
		if !cfg.OIDC.Enabled {
			return errors.New("oidc.enabled is false: there is no upstream to bind")
		}
		ctx := context.Background()
		ds, err := openDataStore(ctx, cfg)
		if err != nil {
			return fmt.Errorf("open database: %w", err)
		}
		defer func() { _ = ds.Close() }()

		counter, ok := ds.User().(services.FederatedUserCounter)
		if !ok {
			return fmt.Errorf("user store %T cannot count federated users", ds.User())
		}
		configured := services.UpstreamBinding(oidcOutputConfig(cfg))
		st, err := services.ReadUpstreamBinding(ctx, ds.RuntimeSettings(), counter, configured)
		if err != nil {
			return err
		}
		out := cmd.OutOrStdout()
		stored := st.Stored
		if stored == "" {
			stored = "(none)"
		}
		_, _ = fmt.Fprintf(out, "stored upstream:     %s\nconfigured upstream: %s\nfederated users:     %d\n", stored, st.Configured, st.FederatedUsers)
		if st.Stored == st.Configured {
			_, _ = fmt.Fprintln(out, "nothing to do: the database is already bound to the configured upstream")
			return nil
		}
		if !oidcRebindConfirm {
			_, _ = fmt.Fprintln(out, "no change made; run again with --confirm to bind the database to the configured upstream")
			return nil
		}
		if err := ds.RuntimeSettings().Set(ctx, services.UpstreamBindingKey, st.Configured); err != nil {
			return fmt.Errorf("store %s: %w", services.UpstreamBindingKey, err)
		}
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).Warn("OIDC upstream binding changed by authserver oidc rebind",
			"old_binding", st.Stored, "new_binding", st.Configured, "federated_users", st.FederatedUsers)
		_, _ = fmt.Fprintln(out, "bound: the database now belongs to the configured upstream")
		return nil
	},
}

func init() {
	oidcRebindCmd.Flags().BoolVar(&oidcRebindConfirm, "confirm", false, "store the configured upstream (without it nothing changes)")
	oidcCmd.AddCommand(oidcRebindCmd)
	rootCmd.AddCommand(oidcCmd)
}

// openDataStore opens the configured database without migrating it.
func openDataStore(ctx context.Context, cfg *config.Config) (output.DataStore, error) {
	return storage.Open(ctx, cfg.Storage, observability.NewNoop())
}
