package storage

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/authplane/authserver/internal/ports/output"
)

// memSettings is a runtime settings store shared by several providers, as
// one database is by several servers.
type memSettings struct {
	mu   sync.Mutex
	vals map[string]string
	err  error
	gets int
}

func (m *memSettings) Get(_ context.Context, key string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gets++
	if m.err != nil {
		return "", m.err
	}
	return m.vals[key], nil
}

func (m *memSettings) Set(_ context.Context, key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.vals == nil {
		m.vals = map[string]string{}
	}
	m.vals[key] = value
	return nil
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }
func newProvider(s *memSettings, c *clock, log *strings.Builder) *PersistedDCRModeProvider {
	p := NewPersistedDCRModeProvider(s, output.DCRMode{Mode: "open", ApprovedRedirects: []string{"https://app/cb"}},
		5*time.Second, slog.New(slog.NewTextHandler(log, nil)))
	p.now = c.now
	return p
}

func mode(t *testing.T, p *PersistedDCRModeProvider) string {
	t.Helper()
	m, err := p.Get(context.Background())
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	return m.Mode
}

// A mode changed through one server -- persisted, then applied there --
// reaches another server sharing the database within the TTL, and the
// changing server applies it at once. With nothing persisted the configured
// mode applies; the approved redirects are the configured ones.
func TestPersistedDCRMode_ReachesEveryServerWithinTheTTL(t *testing.T) {
	store, c, log := &memSettings{}, &clock{t: time.Unix(1_000_000, 0)}, &strings.Builder{}
	a, b := newProvider(store, c, log), newProvider(store, c, log)
	if mode(t, a) != "open" || mode(t, b) != "open" {
		t.Fatal("nothing persisted: want the configured mode")
	}

	// PATCH /admin/settings/dcr on a: persist, then apply.
	_ = store.Set(context.Background(), output.DCRModeSettingKey, "admin_only")
	_ = a.Set(context.Background(), output.DCRMode{Mode: "admin_only"})
	if got := mode(t, a); got != "admin_only" {
		t.Errorf("a after its own change: %q", got)
	}
	if got := mode(t, b); got != "open" {
		t.Errorf("b before its TTL: %q, want the mode it read last", got)
	}
	c.advance(5 * time.Second)
	if got := mode(t, b); got != "admin_only" {
		t.Errorf("b after its TTL: %q, want admin_only", got)
	}
	m, _ := b.Get(context.Background())
	if len(m.ApprovedRedirects) != 1 || m.ApprovedRedirects[0] != "https://app/cb" {
		t.Errorf("approved redirects = %v", m.ApprovedRedirects)
	}

	// Within the TTL the store is not read again.
	gets := store.gets
	mode(t, b)
	mode(t, b)
	if store.gets != gets {
		t.Errorf("read the store %d more times within the TTL", store.gets-gets)
	}
}

// A store that cannot be read fails the lookup (registration then refuses);
// a persisted value nothing writes is ignored for the configured mode, and
// logged once.
func TestPersistedDCRMode_StoreFailureAndInvalidValue(t *testing.T) {
	store, c, log := &memSettings{err: errors.New("dial tcp: refused")}, &clock{t: time.Unix(1_000_000, 0)}, &strings.Builder{}
	p := newProvider(store, c, log)
	if _, err := p.Get(context.Background()); err == nil {
		t.Fatal("store down: want an error, not a mode")
	}

	store.err = nil
	_ = store.Set(context.Background(), output.DCRModeSettingKey, "wide_open")
	if got := mode(t, p); got != "open" {
		t.Errorf("invalid persisted value: %q, want the configured mode", got)
	}
	c.advance(5 * time.Second)
	mode(t, p)
	if n := strings.Count(log.String(), "ignoring invalid persisted DCR mode"); n != 1 {
		t.Errorf("logged the invalid value %d times, want once", n)
	}
}
