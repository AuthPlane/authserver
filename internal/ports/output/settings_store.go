package output

import "context"

// RuntimeSettingsStore manages persistent runtime configuration settings.
// Settings are key-value pairs stored in the runtime_settings table.
// DCRModeSettingKey is the runtime setting the DCR mode is persisted under,
// by the admin API (PATCH /admin/settings/dcr) and the admin CLI (admin dcr
// set), and read by every server with the admin API enabled.
const DCRModeSettingKey = "dcr_mode"

type RuntimeSettingsStore interface {
	// Get returns the value for a setting key. Returns "" if not found.
	Get(ctx context.Context, key string) (string, error)

	// Set persists a setting key-value pair (upsert).
	Set(ctx context.Context, key, value string) error
}
