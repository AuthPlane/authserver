package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/authplane/authserver/internal/ports/output"
)

// dcrCmd is the parent for DCR settings subcommands.
var dcrCmd = &cobra.Command{
	Use:   "dcr",
	Short: "Manage Dynamic Client Registration settings",
	Args:  cobra.NoArgs, // unknown subcommand → loud error (see admin.go)
	RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
}

// --- dcr get ---

var dcrGetCmd = &cobra.Command{
	Use:   "get",
	Short: "Show current DCR settings",
	RunE: func(cmd *cobra.Command, args []string) error {
		env, cleanup, err := openAdminCLI()
		if err != nil {
			return err
		}
		defer cleanup()

		mode, err := env.ds.RuntimeSettings().Get(context.Background(), output.DCRModeSettingKey)
		if err != nil {
			return fmt.Errorf("read dcr mode: %w", err)
		}
		switch mode {
		case "":
			fmt.Printf("DCR mode: %s (dcr.mode; none persisted)\n", env.cfg.DCR.Mode)
		case "open", "approved_redirects", "admin_only":
			fmt.Printf("DCR mode: %s (persisted; servers with the admin API enabled apply it, the others dcr.mode)\n", mode)
		default:
			fmt.Printf("DCR mode: %s (dcr.mode; the persisted value %q is not a valid mode and is ignored)\n",
				env.cfg.DCR.Mode, mode)
		}
		return nil
	},
}

// --- dcr set ---

var dcrSetCmd = &cobra.Command{
	Use:   "set",
	Short: "Update DCR settings",
	RunE: func(cmd *cobra.Command, args []string) error {
		mode, _ := cmd.Flags().GetString("mode")
		if mode == "" {
			return fmt.Errorf("--mode is required (open, admin_only, approved_redirects)")
		}

		valid := map[string]bool{"open": true, "admin_only": true, "approved_redirects": true}
		if !valid[mode] {
			return fmt.Errorf("invalid mode %q: must be open, admin_only, or approved_redirects", mode)
		}

		env, cleanup, err := openAdminCLI()
		if err != nil {
			return err
		}
		defer cleanup()

		if err := env.ds.RuntimeSettings().Set(context.Background(), output.DCRModeSettingKey, mode); err != nil {
			return fmt.Errorf("persist dcr mode: %w", err)
		}
		fmt.Printf("DCR mode set to: %s\n", mode)
		fmt.Printf("Running servers with the admin API enabled apply it within %s; the change is not audited.\n", dcrModeTTL)
		return nil
	},
}

func init() {
	dcrSetCmd.Flags().String("mode", "", "DCR mode: open, admin_only, approved_redirects")

	dcrCmd.AddCommand(dcrGetCmd)
	dcrCmd.AddCommand(dcrSetCmd)
}
