package storage

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/authplane/authserver/internal/ports/output"
)

var _ output.DCRModeProvider = (*PersistedDCRModeProvider)(nil)

// PersistedDCRModeProvider resolves the DCR mode from the runtime setting
// every server reads, so a change made through one server's admin API, or
// with the admin CLI, reaches every server within ttl. With no mode
// persisted it is the configured one; the approved redirects are always
// the configured ones.
//
// A store that cannot be read fails the lookup, which registration answers
// by refusing (the DCRModeProvider contract): a closed default is not
// assumed to be the persisted one.
type PersistedDCRModeProvider struct {
	settings   output.RuntimeSettingsStore
	configured output.DCRMode
	ttl        time.Duration
	now        func() time.Time
	logger     *slog.Logger

	mu          sync.Mutex
	mode        string
	readAt      time.Time
	lastInvalid string
}

// NewPersistedDCRModeProvider returns a provider over settings, falling
// back to configured, that re-reads the setting at most every ttl.
func NewPersistedDCRModeProvider(settings output.RuntimeSettingsStore, configured output.DCRMode, ttl time.Duration, logger *slog.Logger) *PersistedDCRModeProvider {
	return &PersistedDCRModeProvider{settings: settings, configured: configured, ttl: ttl, now: time.Now, logger: logger}
}

// Get returns the mode in force: the persisted one, read at most ttl ago.
func (p *PersistedDCRModeProvider) Get(ctx context.Context) (output.DCRMode, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.readAt.IsZero() || p.now().Sub(p.readAt) >= p.ttl {
		// The time before the read: the value is the database's as of then.
		readAt := p.now()
		persisted, err := p.settings.Get(ctx, output.DCRModeSettingKey)
		if err != nil {
			return output.DCRMode{}, fmt.Errorf("read persisted dcr mode: %w", err)
		}
		p.mode = p.resolve(ctx, persisted)
		p.readAt = readAt
	}
	return output.DCRMode{Mode: p.mode, ApprovedRedirects: slices.Clone(p.configured.ApprovedRedirects)}, nil
}

// resolve maps a persisted value to the mode in force. An unrecognized value
// (written outside the admin API and CLI, which validate) is not trusted: it
// could skew enforcement either way, so the configured mode applies, and the
// value is logged once.
func (p *PersistedDCRModeProvider) resolve(ctx context.Context, persisted string) string {
	switch persisted {
	case "":
		p.lastInvalid = ""
		return p.configured.Mode
	case "open", "approved_redirects", "admin_only":
		p.lastInvalid = ""
		return persisted
	}
	if persisted != p.lastInvalid {
		p.logger.ErrorContext(ctx, "ignoring invalid persisted DCR mode; the configured mode applies",
			"mode", persisted, "configured", p.configured.Mode)
		p.lastInvalid = persisted
	}
	return p.configured.Mode
}

// Set applies mode on this server at once. The caller has persisted it
// already (the admin API writes the setting first), which is how the other
// servers learn of it. Only Mode is applied; the approved redirects stay the
// configured ones.
func (p *PersistedDCRModeProvider) Set(_ context.Context, mode output.DCRMode) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mode = mode.Mode
	p.readAt = p.now()
	return nil
}
