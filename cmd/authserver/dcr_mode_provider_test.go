package main

import (
	"context"
	"log/slog"
	"testing"

	"github.com/authplane/authserver/internal/config"
	"github.com/authplane/authserver/internal/ports/output"
)

type settingsHolding map[string]string

func (s settingsHolding) Get(_ context.Context, key string) (string, error) { return s[key], nil }
func (s settingsHolding) Set(_ context.Context, key, value string) error    { s[key] = value; return nil }

// A mode persisted through the admin API (by any server, or the CLI)
// applies on servers with the admin API enabled; one with it disabled keeps
// dcr.mode, so a persisted "open" never reopens what its config closed.
func TestNewDCRModeProvider_PersistedModeOnlyWithTheAdminAPI(t *testing.T) {
	settings := settingsHolding{output.DCRModeSettingKey: "open"}
	for _, tc := range []struct {
		admin bool
		want  string
	}{{true, "open"}, {false, "admin_only"}} {
		cfg := config.DefaultConfig()
		cfg.Admin.Enabled = tc.admin
		cfg.DCR.Mode = "admin_only"
		got, err := newDCRModeProvider(cfg, settings, slog.New(slog.DiscardHandler)).Get(context.Background())
		if err != nil || got.Mode != tc.want {
			t.Errorf("admin enabled %v: mode %q (err %v), want %q", tc.admin, got.Mode, err, tc.want)
		}
	}
}
