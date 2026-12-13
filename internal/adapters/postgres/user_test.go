//go:build integration_postgres

package postgres_test

import (
	"testing"

	"github.com/authplane/authserver/internal/ports/output"
	"github.com/authplane/authserver/testdata"
)

func TestUserStore(t *testing.T) {
	testdata.RunUserStoreTests(t, func(t *testing.T) output.UserStore {
		return testdata.SetupTestPGStores(t, pgContainerDSN).User
	})
}

func TestUserStoreLock(t *testing.T) {
	testdata.RunUserLockTests(t, func(t *testing.T) testdata.UserLockDeps {
		st := testdata.SetupTestPGStores(t, pgContainerDSN)
		return testdata.UserLockDeps{Users: st.User, Tokens: st.Token, Clients: st.Client, Tx: st.TransactionMgr}
	})
}
