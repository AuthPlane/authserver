package services

import (
	"context"
	"testing"
	"time"

	"github.com/authplane/authserver/internal/domain/audit"
	"github.com/authplane/authserver/internal/observability"
	"github.com/authplane/authserver/internal/ports/output"
	"github.com/authplane/authserver/testdata"
)

// An event is written even when the request that raised it was canceled —
// a client that disconnects (or half-closes) once its request is read must
// not keep its refusal or its committed change out of the table — and it
// still carries the request's IP.
func TestAuditService_RecordSurvivesACancelledRequest(t *testing.T) {
	st := testdata.SetupTestStores(t)
	svc := NewAuditService(st.Audit, observability.NewNoop())
	ctx, cancel := context.WithCancel(observability.WithClientIP(context.Background(), "198.51.100.7"))
	cancel()

	svc.Record(ctx, audit.NewEvent(audit.ActionAuthDenied, "", "", "", "reason=invalid_api_key"))

	events, err := svc.Query(context.Background(), output.AuditFilter{Action: string(audit.ActionAuthDenied), Limit: 10})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(events) != 1 || events[0].IP != "198.51.100.7" {
		t.Fatalf("events = %+v, want one auth.denied from 198.51.100.7", events)
	}
}

// deadlineStore records the context the write was given.
type deadlineStore struct {
	output.AuditStore
	ctx context.Context
}

func (d *deadlineStore) Record(ctx context.Context, _ *audit.Event) error {
	d.ctx = ctx
	return nil
}

// The write is bounded by its own timeout, since it no longer inherits the
// request's.
func TestAuditService_RecordBoundsTheWrite(t *testing.T) {
	store := &deadlineStore{}
	svc := NewAuditService(store, observability.NewNoop())
	svc.Record(context.Background(), audit.NewEvent(audit.ActionUserLogin, "u", "", "", ""))
	dl, ok := store.ctx.Deadline()
	if !ok || time.Until(dl) > auditWriteTimeout {
		t.Fatalf("write deadline = %v (set %t), want within %v", dl, ok, auditWriteTimeout)
	}
}
