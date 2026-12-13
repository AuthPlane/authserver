package config

import (
	"strings"
	"testing"
	"time"
)

// The admin listener's idle timeout defaults to the public listener's and is
// set by AUTHPLANE_ADMIN_IDLE_TIMEOUT; an unparseable value is a boot error,
// and a negative one fails validation.
func TestAdminIdleTimeout(t *testing.T) {
	if got := DefaultConfig().Admin.IdleTimeout; got != 120*time.Second {
		t.Errorf("default = %v, want 120s", got)
	}

	t.Setenv("AUTHPLANE_ADMIN_IDLE_TIMEOUT", "15m")
	cfg := DefaultConfig()
	if err := loadFromEnv(cfg); err != nil {
		t.Fatalf("loadFromEnv: %v", err)
	}
	if cfg.Admin.IdleTimeout != 15*time.Minute {
		t.Errorf("after env = %v, want 15m", cfg.Admin.IdleTimeout)
	}

	t.Setenv("AUTHPLANE_ADMIN_IDLE_TIMEOUT", "900")
	if err := loadFromEnv(DefaultConfig()); err == nil || !strings.Contains(err.Error(), "AUTHPLANE_ADMIN_IDLE_TIMEOUT") {
		t.Errorf("unit-less value: err = %v, want a boot error naming the variable", err)
	}

	cfg = DefaultConfig()
	cfg.Admin.IdleTimeout = -time.Second
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "admin.idle_timeout") {
		t.Errorf("negative value: err = %v, want a validation error", err)
	}
}
