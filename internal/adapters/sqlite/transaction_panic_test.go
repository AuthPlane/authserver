package sqlite_test

import (
	"context"
	"testing"
	"time"

	"github.com/authplane/authserver/testdata"
)

// A panic inside WithTransaction is recovered by the HTTP middleware, so the
// process lives on. The transaction must still be rolled back: SQLite has one
// connection, and an open transaction left behind blocked every later query
// until restart.
func TestWithTransaction_PanicRollsBack(t *testing.T) {
	db := testdata.SetupTestDB(t)
	tm := db.NewStores().TransactionMgr

	func() {
		defer func() {
			if recover() == nil {
				t.Error("WithTransaction swallowed the panic; it must re-panic")
			}
		}()
		_ = tm.WithTransaction(context.Background(), func(context.Context) error {
			panic("boom")
		})
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var n int
	if err := db.DB.QueryRowContext(ctx, "SELECT 1").Scan(&n); err != nil {
		t.Fatalf("query after a recovered panic in a transaction: %v", err)
	}
}
