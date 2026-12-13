package testdata

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/authplane/authserver/internal/domain"
	"github.com/authplane/authserver/internal/ports/output"
)

// UserLockDeps are the stores RunUserLockTests needs, sharing one database.
type UserLockDeps struct {
	Users   output.UserStore
	Tokens  output.TokenStore
	Clients output.ClientStore
	Tx      output.TransactionManager
}

// RunUserLockTests runs the UserStore.LockForUpdate contract on a backend
// with row locks (Postgres): inside a transaction the lock makes a
// concurrent insert that references the user wait for the transaction, and
// once the user was deleted there, the insert fails instead of creating a
// row for a user that no longer exists. User deletion relies on it, so a
// login racing a deletion cannot hand out a token nothing revokes.
func RunUserLockTests(t *testing.T, newDeps func(*testing.T) UserLockDeps) {
	t.Helper()

	t.Run("LockForUpdate_HoldsAConcurrentFamilyInsertUntilCommit", func(t *testing.T) {
		d := newDeps(t)
		ctx := context.Background()
		if err := d.Clients.Create(ctx, newTestClient("client-1")); err != nil {
			t.Fatalf("seed client: %v", err)
		}
		if err := d.Users.Create(ctx, newTestUser("user-1", "user-1@test.com")); err != nil {
			t.Fatalf("seed user: %v", err)
		}

		inserted := make(chan error, 1)
		err := d.Tx.WithTransaction(ctx, func(ctx context.Context) error {
			if err := d.Users.LockForUpdate(ctx, "user-1"); err != nil {
				return err
			}
			// Another connection logs the user in meanwhile.
			go func() { inserted <- d.Tokens.CreateFamily(context.Background(), newTestFamily("fam-racing")) }()
			select {
			case err := <-inserted:
				t.Errorf("the family insert finished while the user's row was locked (err %v)", err)
				return errors.New("not held")
			case <-time.After(300 * time.Millisecond):
			}
			return d.Users.Delete(ctx, "user-1")
		})
		if err != nil {
			t.Fatalf("transaction: %v", err)
		}
		select {
		case err := <-inserted:
			if err == nil {
				t.Error("a family was created for a user deleted while its insert waited")
			} else if !strings.Contains(strings.ToLower(err.Error()), "foreign key") {
				t.Errorf("the waiting insert failed with %v, want its foreign key to the deleted user", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the family insert never finished after the transaction committed")
		}
	})

	t.Run("LockForUpdate_UnknownUser", func(t *testing.T) {
		d := newDeps(t)
		if err := d.Users.LockForUpdate(context.Background(), "nobody"); !errors.Is(err, domain.ErrUserNotFound) {
			t.Errorf("err = %v, want ErrUserNotFound", err)
		}
	})
}
