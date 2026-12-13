package services_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/authplane/authserver/internal/adapters/sqlite"
	"github.com/authplane/authserver/internal/crypto"
	"github.com/authplane/authserver/internal/domain"
	"github.com/authplane/authserver/internal/domain/audit"
	"github.com/authplane/authserver/internal/domain/token"
	"github.com/authplane/authserver/internal/domain/user"
	"github.com/authplane/authserver/internal/observability"
	"github.com/authplane/authserver/internal/ports/input"
	"github.com/authplane/authserver/internal/ports/output"
	"github.com/authplane/authserver/internal/services"
	"github.com/authplane/authserver/testdata"
)

// Revoking all of a user's tokens -- force-logout, forced deletion -- is
// done in the stores every server reads, not left to a server noticing the
// user is gone: when the CLI does it, the running server still has the user
// cached. So the access tokens tracked for the user's families are
// blacklisted, and the user's Mint issuances (with the tokens exchanged from
// them) are revoked.

const revokeClient, revokeResource = "revoke-client", "res-revoke-user"

type userRevokeEnv struct {
	svc  *services.AdminService
	st   *sqlite.Stores
	user string
}

// newUserRevokeEnv builds the admin service on its own stores; wrap, if
// given, wraps the revocation store the service is given.
func newUserRevokeEnv(t *testing.T, wrap func(output.RevocationStore) output.RevocationStore) *userRevokeEnv {
	t.Helper()
	st := testdata.SetupTestStores(t)
	var revocation output.RevocationStore = st.Revocation
	if wrap != nil {
		revocation = wrap(revocation)
	}
	obs := observability.NewNoop()
	svc := services.NewAdminService(
		st.Client, st.User, st.Token, st.Audit, obs, services.NewAuditService(st.Audit, obs),
		services.WithRevocationStore(revocation),
		services.WithUserIssuanceStore(st.Issuance),
		services.WithTransactionManager(st.TransactionMgr),
	)
	u, err := svc.CreateUser(context.Background(), input.CreateUserRequest{
		Email: "revoke@example.com", Password: "pass", Role: user.RoleUser})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	testdata.EnsureClient(t, st.Client, revokeClient)
	testdata.CreateMintResource(t, st, revokeResource, "revoke-user", "https://mcp.test/revoke")
	return &userRevokeEnv{svc: svc, st: st, user: u.ID}
}

// families seeds n active families for the user, one tracked access-token
// JTI each, and returns the JTIs.
func (e *userRevokeEnv) families(t *testing.T, n int) []string {
	t.Helper()
	ctx := context.Background()
	var jtis []string
	for i := range n {
		fam := &token.Family{ID: crypto.GenerateRandomString(16), ClientID: revokeClient, UserID: e.user,
			Scope: "tools/echo", Status: token.FamilyActive, CreatedAt: time.Now().UTC()}
		if err := e.st.Token.CreateFamily(ctx, fam); err != nil {
			t.Fatalf("create family: %v", err)
		}
		jti := fmt.Sprintf("jti-%d-%s", i, fam.ID)
		if err := e.st.Revocation.TrackJTI(ctx, jti, fam.ID, time.Now().Add(time.Hour)); err != nil {
			t.Fatalf("track jti: %v", err)
		}
		jtis = append(jtis, jti)
	}
	return jtis
}

func (e *userRevokeEnv) assertBlacklisted(t *testing.T, jtis []string, want bool) {
	t.Helper()
	for _, jti := range jtis {
		got, err := e.st.Revocation.IsRevoked(context.Background(), jti)
		if err != nil {
			t.Fatalf("is revoked %s: %v", jti, err)
		}
		if got != want {
			t.Fatalf("access token %s blacklisted = %v, want %v", jti, got, want)
		}
	}
}

func TestAdmin_DeleteUser_Force_RevokesTheUsersTokensInTheStore(t *testing.T) {
	env := newUserRevokeEnv(t, nil)
	jtis := env.families(t, 2)
	testdata.CreateIssuance(t, env.st, "iss-del-1", env.user, revokeClient, revokeResource, revokeClient, "")
	// Exchanged from it by another client: reached through parent_jti.
	testdata.CreateIssuance(t, env.st, "iss-del-exchanged", env.user, "exchanger", revokeResource, revokeClient, "iss-del-1")

	if err := env.svc.DeleteUser(context.Background(), env.user, true); err != nil {
		t.Fatalf("force delete: %v", err)
	}
	env.assertBlacklisted(t, jtis, true)
	for _, jti := range []string{"iss-del-1", "iss-del-exchanged"} {
		if !testdata.IssuanceRevoked(t, env.st, jti) {
			t.Errorf("issuance %s still live after the user was deleted", jti)
		}
	}
}

func TestAdmin_ForceLogoutUser_BlacklistsEveryFamilyPastOnePage(t *testing.T) {
	env := newUserRevokeEnv(t, nil)
	jtis := env.families(t, 501) // one more than a page of families
	testdata.CreateIssuance(t, env.st, "iss-logout-1", env.user, revokeClient, revokeResource, revokeClient, "")

	n, err := env.svc.ForceLogoutUser(context.Background(), env.user)
	if err != nil {
		t.Fatalf("force logout: %v", err)
	}
	if n != 501 {
		t.Errorf("families revoked = %d, want 501", n)
	}
	env.assertBlacklisted(t, jtis, true)
	if !testdata.IssuanceRevoked(t, env.st, "iss-logout-1") {
		t.Error("the user's issuance is still live after force-logout")
	}
}

// A blacklist that fails fails the operation, which reports nothing as done
// and is safe to repeat: run again with the store back, it blacklists what
// the first run could not. A forced delete that fails leaves the user.
func TestAdmin_RevokeUserTokens_FailsClosedAndIsRetrySafe(t *testing.T) {
	for _, op := range []string{"force-logout", "delete"} {
		t.Run(op, func(t *testing.T) {
			failing := true
			env := newUserRevokeEnv(t, func(r output.RevocationStore) output.RevocationStore {
				return switchableBlacklist{RevocationStore: r, failing: &failing}
			})
			jtis := env.families(t, 2)
			ctx := context.Background()
			run := func() error {
				if op == "force-logout" {
					_, err := env.svc.ForceLogoutUser(ctx, env.user)
					return err
				}
				return env.svc.DeleteUser(ctx, env.user, true)
			}
			if err := run(); err == nil {
				t.Fatalf("%s succeeded although the access tokens could not be blacklisted", op)
			}
			env.assertBlacklisted(t, jtis, false)
			if _, err := env.st.User.GetByID(ctx, env.user); err != nil {
				t.Fatalf("the user is gone after the failed %s: %v", op, err)
			}
			failing = false
			if err := run(); err != nil {
				t.Fatalf("%s retried: %v", op, err)
			}
			env.assertBlacklisted(t, jtis, true)
		})
	}
}

type switchableBlacklist struct {
	output.RevocationStore
	failing *bool
}

func (s switchableBlacklist) RevokeByUser(ctx context.Context, userID string) error {
	if *s.failing {
		return errors.New("revocation store unavailable")
	}
	return s.RevocationStore.RevokeByUser(ctx, userID)
}

// A family revoked earlier whose access-token JTIs were never blacklisted
// (a denylist failure at reuse detection or revocation) still has them
// blacklisted by force-logout: the blacklist is by user, not by active
// family.
func TestAdmin_ForceLogoutUser_BlacklistsAlreadyRevokedFamilies(t *testing.T) {
	env := newUserRevokeEnv(t, nil)
	jtis := env.families(t, 2)
	ctx := context.Background()
	if _, err := env.st.Token.RevokeByUserID(ctx, env.user); err != nil {
		t.Fatalf("revoke families: %v", err)
	}
	env.assertBlacklisted(t, jtis, false)
	if _, err := env.svc.ForceLogoutUser(ctx, env.user); err != nil {
		t.Fatalf("force logout: %v", err)
	}
	env.assertBlacklisted(t, jtis, true)
}

// Deleting a user without force -- allowed when no refresh family of theirs
// is active -- still revokes every token of theirs that outlives the
// families: tracked JTIs of revoked families and their issuances.
func TestAdmin_DeleteUser_NoForce_RevokesWhatOutlivesTheFamilies(t *testing.T) {
	env := newUserRevokeEnv(t, nil)
	jtis := env.families(t, 1)
	ctx := context.Background()
	if _, err := env.st.Token.RevokeByUserID(ctx, env.user); err != nil {
		t.Fatalf("revoke families: %v", err)
	}
	testdata.CreateIssuance(t, env.st, "iss-noforce", env.user, revokeClient, revokeResource, revokeClient, "")
	if err := env.svc.DeleteUser(ctx, env.user, false); err != nil {
		t.Fatalf("delete without force: %v", err)
	}
	env.assertBlacklisted(t, jtis, true)
	if !testdata.IssuanceRevoked(t, env.st, "iss-noforce") {
		t.Error("the deleted user's issuance is still live")
	}
}

// orderingTokens and orderingTx record where the family revocation runs.
type orderingTokens struct {
	output.TokenStore
	log *[]string
	tx  *bool
}

func (o orderingTokens) RevokeByUserID(ctx context.Context, userID string) (int, error) {
	*o.log = append(*o.log, fmt.Sprintf("revoke families (in transaction: %v)", *o.tx))
	return o.TokenStore.RevokeByUserID(ctx, userID)
}

func (o orderingTokens) ListFamilies(ctx context.Context, f output.FamilyFilter) ([]token.Family, int, error) {
	*o.log = append(*o.log, fmt.Sprintf("count active families (in transaction: %v)", *o.tx))
	return o.TokenStore.ListFamilies(ctx, f)
}

type orderingRevocation struct {
	output.RevocationStore
	log *[]string
}

func (o orderingRevocation) RevokeByUser(ctx context.Context, userID string) error {
	*o.log = append(*o.log, "blacklist")
	return o.RevocationStore.RevokeByUser(ctx, userID)
}

type orderingTx struct {
	output.TransactionManager
	tx *bool
}

func (o orderingTx) WithTransaction(ctx context.Context, fn func(context.Context) error) error {
	*o.tx = true
	defer func() { *o.tx = false }()
	return o.TransactionManager.WithTransaction(ctx, fn)
}

// Force-logout commits the family revocation on its own, before the
// blacklist runs and outside any transaction: on Postgres a transaction
// would hide the revocation from a refresh in flight until commit, and the
// refresh would mint, track and return an access token the blacklist (run
// before that track) missed.
func TestAdmin_ForceLogoutUser_RevokesFamiliesBeforeBlacklistingOutsideATransaction(t *testing.T) {
	st := testdata.SetupTestStores(t)
	var log []string
	inTx := false
	svc := services.NewAdminService(
		st.Client, st.User, orderingTokens{TokenStore: st.Token, log: &log, tx: &inTx}, st.Audit,
		observability.NewNoop(), nil,
		services.WithRevocationStore(orderingRevocation{RevocationStore: st.Revocation, log: &log}),
		services.WithUserIssuanceStore(st.Issuance),
		services.WithTransactionManager(orderingTx{TransactionManager: st.TransactionMgr, tx: &inTx}),
	)
	u, err := svc.CreateUser(context.Background(), input.CreateUserRequest{
		Email: "order@example.com", Password: "pass", Role: user.RoleUser})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, err := svc.ForceLogoutUser(context.Background(), u.ID); err != nil {
		t.Fatalf("force logout: %v", err)
	}
	want := []string{"revoke families (in transaction: false)", "blacklist"}
	if fmt.Sprint(log) != fmt.Sprint(want) {
		t.Errorf("force-logout ran %v, want %v", log, want)
	}
}

// orderingUsers records where the user's row is locked.
type orderingUsers struct {
	output.UserStore
	log *[]string
	tx  *bool
}

func (o orderingUsers) LockForUpdate(ctx context.Context, id string) error {
	*o.log = append(*o.log, fmt.Sprintf("lock user (in transaction: %v)", *o.tx))
	return o.UserStore.LockForUpdate(ctx, id)
}

// A forced delete revokes the user's families on their own, outside any
// transaction and before the blacklist, as force-logout does; then, in a
// transaction that starts by locking the user's row, revokes whatever was
// issued since and deletes the user.
func TestAdmin_DeleteUser_Force_RevokesFirstThenLocksTheUserInTheTransaction(t *testing.T) {
	st := testdata.SetupTestStores(t)
	var log []string
	inTx := false
	svc := services.NewAdminService(
		st.Client, orderingUsers{UserStore: st.User, log: &log, tx: &inTx},
		orderingTokens{TokenStore: st.Token, log: &log, tx: &inTx}, st.Audit,
		observability.NewNoop(), nil,
		services.WithRevocationStore(orderingRevocation{RevocationStore: st.Revocation, log: &log}),
		services.WithUserIssuanceStore(st.Issuance),
		services.WithTransactionManager(orderingTx{TransactionManager: st.TransactionMgr, tx: &inTx}),
	)
	u, err := svc.CreateUser(context.Background(), input.CreateUserRequest{
		Email: "order-delete@example.com", Password: "pass", Role: user.RoleUser})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := svc.DeleteUser(context.Background(), u.ID, true); err != nil {
		t.Fatalf("force delete: %v", err)
	}
	want := []string{
		"revoke families (in transaction: false)", "blacklist",
		"lock user (in transaction: true)", "count active families (in transaction: true)",
		"revoke families (in transaction: true)", "blacklist",
	}
	if fmt.Sprint(log) != fmt.Sprint(want) {
		t.Errorf("forced delete ran %v, want %v", log, want)
	}
}

// auditDetails returns the details of the events recorded with action.
func auditDetails(t *testing.T, st *sqlite.Stores, action audit.Action) []string {
	t.Helper()
	events, err := st.Audit.Query(context.Background(), output.AuditFilter{Action: string(action), Limit: 10})
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}
	var details []string
	for _, e := range events {
		details = append(details, e.Detail)
	}
	return details
}

// A forced delete records what it revoked: the families and issuances of
// the committed pass before the delete's transaction, which revokes
// nothing more when nothing was issued in between.
func TestAdmin_DeleteUser_Force_AuditsWhatItRevoked(t *testing.T) {
	env := newUserRevokeEnv(t, nil)
	env.families(t, 3)
	testdata.CreateIssuance(t, env.st, "iss-audit-1", env.user, revokeClient, revokeResource, revokeClient, "")

	if err := env.svc.DeleteUser(context.Background(), env.user, true); err != nil {
		t.Fatalf("force delete: %v", err)
	}
	want := fmt.Sprintf("user=%s force=true revoked=3 issuances=1", env.user)
	if got := auditDetails(t, env.st, audit.ActionUserDeleted); fmt.Sprint(got) != fmt.Sprint([]string{want}) {
		t.Errorf("user.deleted details = %q, want [%q]", got, want)
	}
}

// lockFails is a user store whose row lock fails.
type lockFails struct{ output.UserStore }

func (lockFails) LockForUpdate(context.Context, string) error {
	return errors.New("lock user: database is locked")
}

// A forced delete that revoked the user's tokens and then failed to delete
// the user leaves the tokens revoked: the trail records that as a
// force-logout, marked delete=failed, and no deletion.
func TestAdmin_DeleteUser_Force_FailedDeleteIsAuditedAsForceLogout(t *testing.T) {
	st := testdata.SetupTestStores(t)
	obs := observability.NewNoop()
	svc := services.NewAdminService(
		st.Client, lockFails{st.User}, st.Token, st.Audit, obs, services.NewAuditService(st.Audit, obs),
		services.WithRevocationStore(st.Revocation),
		services.WithUserIssuanceStore(st.Issuance),
		services.WithTransactionManager(st.TransactionMgr),
	)
	u, err := svc.CreateUser(context.Background(), input.CreateUserRequest{
		Email: "fail-delete@example.com", Password: "pass", Role: user.RoleUser})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	env := &userRevokeEnv{svc: svc, st: st, user: u.ID}
	testdata.EnsureClient(t, st.Client, revokeClient)
	jtis := env.families(t, 1)

	if err := svc.DeleteUser(context.Background(), u.ID, true); err == nil {
		t.Fatal("force delete succeeded with a failing lock")
	}
	env.assertBlacklisted(t, jtis, true)
	want := fmt.Sprintf("user=%s revoked=1 issuances=0 delete=failed", u.ID)
	if got := auditDetails(t, st, audit.ActionForceLogout); fmt.Sprint(got) != fmt.Sprint([]string{want}) {
		t.Errorf("user.force_logout details = %q, want [%q]", got, want)
	}
	if got := auditDetails(t, st, audit.ActionUserDeleted); len(got) != 0 {
		t.Errorf("a failed delete was audited as user.deleted: %q", got)
	}
}

// A delete without --force revokes in its transaction only, and records
// what that revoked once it committed; one it refuses records nothing.
func TestAdmin_DeleteUser_NoForce_AuditsWhatItsTransactionRevoked(t *testing.T) {
	env := newUserRevokeEnv(t, nil)
	testdata.CreateIssuance(t, env.st, "iss-noforce-audit", env.user, revokeClient, revokeResource, revokeClient, "")

	if err := env.svc.DeleteUser(context.Background(), env.user, false); err != nil {
		t.Fatalf("delete: %v", err)
	}
	want := fmt.Sprintf("user=%s force=false revoked=0 issuances=1", env.user)
	if got := auditDetails(t, env.st, audit.ActionUserDeleted); fmt.Sprint(got) != fmt.Sprint([]string{want}) {
		t.Errorf("user.deleted details = %q, want [%q]", got, want)
	}

	refused := newUserRevokeEnv(t, nil)
	refused.families(t, 1)
	if err := refused.svc.DeleteUser(context.Background(), refused.user, false); !errors.Is(err, domain.ErrUserHasActiveTokens) {
		t.Fatalf("delete of a user with an active family: err = %v, want ErrUserHasActiveTokens", err)
	}
	for _, action := range []audit.Action{audit.ActionForceLogout, audit.ActionUserDeleted} {
		if got := auditDetails(t, refused.st, action); len(got) != 0 {
			t.Errorf("a refused delete recorded %s: %q", action, got)
		}
	}
}

// familyAfterPrePass creates a family for the user, committed, right after
// the forced delete's committed family revocation -- a code redeemed in
// between -- so the delete's transaction has one to revoke.
// It injects only outside a transaction: inside one, SQLite's single
// connection is held, and the insert would wait for it forever.
type familyAfterPrePass struct {
	output.TokenStore
	env  *userRevokeEnv
	t    *testing.T
	done *bool
	inTx *bool
}

func (f familyAfterPrePass) RevokeByUserID(ctx context.Context, userID string) (int, error) {
	n, err := f.TokenStore.RevokeByUserID(ctx, userID)
	if !*f.done && !*f.inTx {
		*f.done = true
		f.env.families(f.t, 1)
	}
	return n, err
}

// userDeleteFails is a user store whose Delete fails.
type userDeleteFails struct{ output.UserStore }

func (userDeleteFails) Delete(context.Context, string) error {
	return errors.New("delete user: disk I/O error")
}

// A forced delete whose transaction rolls back revoked only what its
// committed first pass revoked: the trail does not count the transaction's
// revocations, which the rollback undid.
func TestAdmin_DeleteUser_Force_FailedDeleteCountsOnlyWhatCommitted(t *testing.T) {
	st := testdata.SetupTestStores(t)
	obs := observability.NewNoop()
	env := &userRevokeEnv{st: st}
	done, inTx := false, false
	env.svc = services.NewAdminService(
		st.Client, userDeleteFails{st.User}, familyAfterPrePass{TokenStore: st.Token, env: env, t: t, done: &done, inTx: &inTx},
		st.Audit, obs, services.NewAuditService(st.Audit, obs),
		services.WithRevocationStore(st.Revocation),
		services.WithUserIssuanceStore(st.Issuance),
		services.WithTransactionManager(orderingTx{TransactionManager: st.TransactionMgr, tx: &inTx}),
	)
	u, err := env.svc.CreateUser(context.Background(), input.CreateUserRequest{
		Email: "rollback@example.com", Password: "pass", Role: user.RoleUser})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	env.user = u.ID
	testdata.EnsureClient(t, st.Client, revokeClient)
	env.families(t, 2)

	if err := env.svc.DeleteUser(context.Background(), u.ID, true); err == nil {
		t.Fatal("force delete succeeded with a failing delete")
	}
	want := fmt.Sprintf("user=%s revoked=2 issuances=0 delete=failed", u.ID)
	if got := auditDetails(t, st, audit.ActionForceLogout); fmt.Sprint(got) != fmt.Sprint([]string{want}) {
		t.Errorf("user.force_logout details = %q, want [%q]", got, want)
	}
	if _, active, err := st.Token.ListFamilies(context.Background(), output.FamilyFilter{UserID: u.ID, Status: "active", Limit: 1}); err != nil || active != 1 {
		t.Errorf("active families after the rollback = %d (err %v), want the one created after the first pass", active, err)
	}
}

// A revocation of the user's tokens that fails part-way has still revoked
// the families its first step committed: the trail records that, as an
// incomplete force-logout -- from force-logout itself, and from a forced
// delete, which then deletes nothing.
func TestAdmin_PartialRevocationIsAudited(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(*services.AdminService, string) error
		want string
	}{
		{"force-logout", func(svc *services.AdminService, id string) error {
			_, err := svc.ForceLogoutUser(context.Background(), id)
			return err
		}, "user=%s revoked=2 issuances=0 incomplete=true"},
		{"forced delete", func(svc *services.AdminService, id string) error {
			return svc.DeleteUser(context.Background(), id, true)
		}, "user=%s revoked=2 issuances=0 incomplete=true delete=failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failing := true
			env := newUserRevokeEnv(t, func(r output.RevocationStore) output.RevocationStore {
				return switchableBlacklist{RevocationStore: r, failing: &failing}
			})
			env.families(t, 2)
			if err := tc.run(env.svc, env.user); err == nil {
				t.Fatal("succeeded with the blacklist failing")
			}
			want := fmt.Sprintf(tc.want, env.user)
			if got := auditDetails(t, env.st, audit.ActionForceLogout); fmt.Sprint(got) != fmt.Sprint([]string{want}) {
				t.Errorf("user.force_logout details = %q, want [%q]", got, want)
			}
		})
	}

	// Nothing committed (no family to revoke), nothing recorded.
	failing := true
	env := newUserRevokeEnv(t, func(r output.RevocationStore) output.RevocationStore {
		return switchableBlacklist{RevocationStore: r, failing: &failing}
	})
	if _, err := env.svc.ForceLogoutUser(context.Background(), env.user); err == nil {
		t.Fatal("succeeded with the blacklist failing")
	}
	if got := auditDetails(t, env.st, audit.ActionForceLogout); len(got) != 0 {
		t.Errorf("a revocation that committed nothing was recorded: %q", got)
	}
}

// deleteCancels is a user store whose Delete cancels the request and fails,
// as a client that hung up mid-delete.
type deleteCancels struct {
	output.UserStore
	cancel context.CancelFunc
}

func (d deleteCancels) Delete(context.Context, string) error {
	d.cancel()
	return context.Canceled
}

// A forced delete whose request is canceled after its revocation committed
// still records it: the audit write does not inherit the cancellation.
func TestAdmin_DeleteUser_Force_CanceledRequestIsStillAudited(t *testing.T) {
	st := testdata.SetupTestStores(t)
	obs := observability.NewNoop()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := services.NewAdminService(
		st.Client, deleteCancels{UserStore: st.User, cancel: cancel}, st.Token, st.Audit, obs,
		services.NewAuditService(st.Audit, obs),
		services.WithRevocationStore(st.Revocation),
		services.WithUserIssuanceStore(st.Issuance),
		services.WithTransactionManager(st.TransactionMgr),
	)
	u, err := svc.CreateUser(context.Background(), input.CreateUserRequest{
		Email: "canceled@example.com", Password: "pass", Role: user.RoleUser})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	env := &userRevokeEnv{svc: svc, st: st, user: u.ID}
	testdata.EnsureClient(t, st.Client, revokeClient)
	env.families(t, 1)

	if err := svc.DeleteUser(ctx, u.ID, true); err == nil {
		t.Fatal("delete succeeded with a canceled request")
	}
	want := fmt.Sprintf("user=%s revoked=1 issuances=0 delete=failed", u.ID)
	if got := auditDetails(t, st, audit.ActionForceLogout); fmt.Sprint(got) != fmt.Sprint([]string{want}) {
		t.Errorf("user.force_logout details = %q, want [%q]", got, want)
	}
}

// revokeEnvWith builds the admin service on its own stores with any of the
// user, revocation and issuance stores and the transaction manager
// wrapped, and creates the user and the client its families need.
func revokeEnvWith(t *testing.T,
	users func(output.UserStore) output.UserStore,
	revocation func(output.RevocationStore) output.RevocationStore,
	issuances func(output.IssuanceStore) output.IssuanceStore,
	txm func(output.TransactionManager) output.TransactionManager,
) *userRevokeEnv {
	t.Helper()
	st := testdata.SetupTestStores(t)
	var u output.UserStore = st.User
	var r output.RevocationStore = st.Revocation
	var i output.IssuanceStore = st.Issuance
	var tm output.TransactionManager = st.TransactionMgr
	if users != nil {
		u = users(u)
	}
	if revocation != nil {
		r = revocation(r)
	}
	if issuances != nil {
		i = issuances(i)
	}
	if txm != nil {
		tm = txm(tm)
	}
	obs := observability.NewNoop()
	svc := services.NewAdminService(st.Client, u, st.Token, st.Audit, obs, services.NewAuditService(st.Audit, obs),
		services.WithRevocationStore(r), services.WithUserIssuanceStore(i), services.WithTransactionManager(tm))
	created, err := svc.CreateUser(context.Background(), input.CreateUserRequest{
		Email: "env-" + crypto.GenerateRandomString(6) + "@example.com", Password: "pass", Role: user.RoleUser})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	testdata.EnsureClient(t, st.Client, revokeClient)
	testdata.CreateMintResource(t, st, revokeResource, "revoke-user", "https://mcp.test/revoke")
	return &userRevokeEnv{svc: svc, st: st, user: created.ID}
}

// issuancesFail is an issuance store whose subject revocation fails.
type issuancesFail struct{ output.IssuanceStore }

func (issuancesFail) RevokeBySubject(context.Context, string) (int, error) {
	return 0, errors.New("issuance store unavailable")
}

// A revocation that fails at its last step (the issuances) has revoked the
// families and blacklisted their tokens: that is recorded too.
func TestAdmin_PartialRevocationAtTheIssuancesIsAudited(t *testing.T) {
	env := revokeEnvWith(t, nil, nil, func(i output.IssuanceStore) output.IssuanceStore { return issuancesFail{i} }, nil)
	jtis := env.families(t, 2)
	if _, err := env.svc.ForceLogoutUser(context.Background(), env.user); err == nil {
		t.Fatal("succeeded with the issuance store failing")
	}
	env.assertBlacklisted(t, jtis, true)
	want := fmt.Sprintf("user=%s revoked=2 issuances=0 incomplete=true", env.user)
	if got := auditDetails(t, env.st, audit.ActionForceLogout); fmt.Sprint(got) != fmt.Sprint([]string{want}) {
		t.Errorf("user.force_logout details = %q, want [%q]", got, want)
	}
}

// cancelAfterTx runs the transaction, then cancels the request, as a client
// that hung up just as its delete committed.
type cancelAfterTx struct {
	output.TransactionManager
	cancel context.CancelFunc
}

func (c cancelAfterTx) WithTransaction(ctx context.Context, fn func(context.Context) error) error {
	err := c.TransactionManager.WithTransaction(ctx, fn)
	c.cancel()
	return err
}

// issuancesCancel revokes the issuances, then cancels the request.
type issuancesCancel struct {
	output.IssuanceStore
	cancel context.CancelFunc
}

func (i issuancesCancel) RevokeBySubject(ctx context.Context, subject string) (int, error) {
	n, err := i.IssuanceStore.RevokeBySubject(ctx, subject)
	i.cancel()
	return n, err
}

// blacklistCancels cancels the request and fails, part-way through a
// revocation.
type blacklistCancels struct {
	output.RevocationStore
	cancel context.CancelFunc
}

func (b blacklistCancels) RevokeByUser(context.Context, string) error {
	b.cancel()
	return context.Canceled
}

// Every event a user's revocation or deletion records is recorded when the
// request that asked for it is canceled just as it finishes: the change
// happened either way.
func TestAdmin_UserRevocationEventsSurviveACanceledRequest(t *testing.T) {
	t.Run("user.deleted", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		env := revokeEnvWith(t, nil, nil, nil, func(tm output.TransactionManager) output.TransactionManager {
			return cancelAfterTx{TransactionManager: tm, cancel: cancel}
		})
		if err := env.svc.DeleteUser(ctx, env.user, false); err != nil {
			t.Fatalf("delete: %v", err)
		}
		if got := auditDetails(t, env.st, audit.ActionUserDeleted); len(got) != 1 {
			t.Errorf("user.deleted events = %q, want one", got)
		}
	})
	t.Run("force-logout", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		env := revokeEnvWith(t, nil, nil, func(i output.IssuanceStore) output.IssuanceStore {
			return issuancesCancel{IssuanceStore: i, cancel: cancel}
		}, nil)
		env.families(t, 1)
		if _, err := env.svc.ForceLogoutUser(ctx, env.user); err != nil {
			t.Fatalf("force logout: %v", err)
		}
		want := fmt.Sprintf("user=%s revoked=1 issuances=0", env.user)
		if got := auditDetails(t, env.st, audit.ActionForceLogout); fmt.Sprint(got) != fmt.Sprint([]string{want}) {
			t.Errorf("user.force_logout details = %q, want [%q]", got, want)
		}
	})
	t.Run("incomplete force-logout", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		env := revokeEnvWith(t, nil, func(r output.RevocationStore) output.RevocationStore {
			return blacklistCancels{RevocationStore: r, cancel: cancel}
		}, nil, nil)
		env.families(t, 1)
		if _, err := env.svc.ForceLogoutUser(ctx, env.user); err == nil {
			t.Fatal("succeeded with the blacklist failing")
		}
		want := fmt.Sprintf("user=%s revoked=1 issuances=0 incomplete=true", env.user)
		if got := auditDetails(t, env.st, audit.ActionForceLogout); fmt.Sprint(got) != fmt.Sprint([]string{want}) {
			t.Errorf("user.force_logout details = %q, want [%q]", got, want)
		}
	})
}
