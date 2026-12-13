package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/authplane/authserver/internal/crypto"
	"github.com/authplane/authserver/internal/observability"
	"github.com/authplane/authserver/internal/ports/output"
)

// RevocationStore implements output.RevocationStore for SQLite.
type RevocationStore struct {
	db      *sql.DB
	logger  *slog.Logger
	tracer  trace.Tracer
	metrics *observability.Metrics
}

var _ output.RevocationStore = (*RevocationStore)(nil)

// TrackJTI records that a JTI was issued for a given family with its expiry.
func (s *RevocationStore) TrackJTI(ctx context.Context, jti, familyID string, expiresAt time.Time) error {
	ctx, span := s.tracer.Start(ctx, "SQLite.TrackJTI")
	defer span.End()
	start := time.Now()

	_, err := dbOrTx(ctx, s.db).ExecContext(ctx,
		`INSERT OR IGNORE INTO access_token_jtis (jti, family_id, expires_at) VALUES (?, ?, ?)`,
		jti, familyID, formatTime(expiresAt),
	)

	s.metrics.DBOperationDuration.Record(ctx, time.Since(start).Seconds(), dbAttrs("track_jti"))

	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	return nil
}

// RevokeByFamily adds all JTIs belonging to a family to the blacklist.
func (s *RevocationStore) RevokeByFamily(ctx context.Context, familyID string) error {
	ctx, span := s.tracer.Start(ctx, "SQLite.RevokeByFamily")
	defer span.End()
	start := time.Now()

	// One transaction: an error always means the denylist rows are not
	// written, never that only the issuance bookkeeping failed.
	err := (&TransactionManager{db: s.db}).WithTransaction(ctx, func(ctx context.Context) error {
		if _, txErr := dbOrTx(ctx, s.db).ExecContext(ctx,
			`INSERT OR IGNORE INTO revoked_jtis (jti, expires_at)
			 SELECT jti, expires_at FROM access_token_jtis WHERE family_id = ?`,
			familyID,
		); txErr != nil {
			return txErr
		}
		// The issuance rows of those tokens carry the revocation too, so
		// the admin Issuances view does not show them active until expiry.
		_, txErr := dbOrTx(ctx, s.db).ExecContext(ctx,
			`UPDATE issuances SET revoked_at = ?
			  WHERE revoked_at IS NULL
			    AND jti IN (SELECT jti FROM access_token_jtis WHERE family_id = ?)`,
			formatTime(time.Now().UTC()), familyID,
		)
		return txErr
	})

	s.metrics.DBOperationDuration.Record(ctx, time.Since(start).Seconds(), dbAttrs("revoke_by_family"))

	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	return nil
}

// RevokeByUser blacklists every tracked JTI of every family of the user,
// whatever the family's status, in one statement.
func (s *RevocationStore) RevokeByUser(ctx context.Context, userID string) error {
	ctx, span := s.tracer.Start(ctx, "SQLite.RevokeByUser")
	defer span.End()
	start := time.Now()

	_, err := dbOrTx(ctx, s.db).ExecContext(ctx,
		`INSERT OR IGNORE INTO revoked_jtis (jti, expires_at)
		 SELECT j.jti, j.expires_at
		   FROM access_token_jtis j
		   JOIN token_families f ON f.id = j.family_id
		  WHERE f.user_id = ?`,
		userID,
	)

	s.metrics.DBOperationDuration.Record(ctx, time.Since(start).Seconds(), dbAttrs("revoke_by_user"))

	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	return nil
}

// RevokeByClient blacklists the access tokens of every family of a client
// and marks their issuance rows, in one transaction.
func (s *RevocationStore) RevokeByClient(ctx context.Context, clientID string) error {
	ctx, span := s.tracer.Start(ctx, "SQLite.RevokeByClient")
	defer span.End()
	start := time.Now()

	err := (&TransactionManager{db: s.db}).WithTransaction(ctx, func(ctx context.Context) error {
		if _, txErr := dbOrTx(ctx, s.db).ExecContext(ctx,
			`INSERT OR IGNORE INTO revoked_jtis (jti, expires_at)
			 SELECT j.jti, j.expires_at
			   FROM access_token_jtis j
			   JOIN token_families f ON f.id = j.family_id
			  WHERE f.client_id = ?`,
			clientID,
		); txErr != nil {
			return txErr
		}
		_, txErr := dbOrTx(ctx, s.db).ExecContext(ctx,
			`UPDATE issuances SET revoked_at = ?
			  WHERE revoked_at IS NULL
			    AND jti IN (SELECT j.jti FROM access_token_jtis j
			                  JOIN token_families f ON f.id = j.family_id
			                 WHERE f.client_id = ?)`,
			formatTime(time.Now().UTC()), clientID,
		)
		return txErr
	})

	s.metrics.DBOperationDuration.Record(ctx, time.Since(start).Seconds(), dbAttrs("revoke_by_client"))

	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	return nil
}

// RevokeJTI adds a single JTI to the blacklist until expiresAt.
func (s *RevocationStore) RevokeJTI(ctx context.Context, jti string, expiresAt time.Time) error {
	ctx, span := s.tracer.Start(ctx, "SQLite.RevokeJTI")
	defer span.End()
	start := time.Now()

	// time.Unix(0, 0) is the likely mistake (an exp claim read as 0), and
	// it is not IsZero.
	if expiresAt.IsZero() || expiresAt.Unix() <= 0 {
		err := fmt.Errorf("revoke jti %q: expiry is required", jti)
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return err
	}

	// julianday compares instants; the stored RFC3339Nano strings do not sort
	// as times when their fractional parts differ in length.
	// One transaction, as in RevokeByFamily.
	err := (&TransactionManager{db: s.db}).WithTransaction(ctx, func(ctx context.Context) error {
		if _, txErr := dbOrTx(ctx, s.db).ExecContext(ctx,
			`INSERT INTO revoked_jtis (jti, expires_at) VALUES (?, ?)
			 ON CONFLICT (jti) DO UPDATE SET expires_at = excluded.expires_at
			 WHERE julianday(excluded.expires_at) > julianday(revoked_jtis.expires_at)`,
			jti, formatTime(expiresAt),
		); txErr != nil {
			return txErr
		}
		_, txErr := dbOrTx(ctx, s.db).ExecContext(ctx,
			`UPDATE issuances SET revoked_at = ? WHERE jti = ? AND revoked_at IS NULL`,
			formatTime(time.Now().UTC()), jti,
		)
		return txErr
	})

	s.metrics.DBOperationDuration.Record(ctx, time.Since(start).Seconds(), dbAttrs("revoke_jti"))

	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return err
	}
	return nil
}

// IsRevoked checks if a JTI is in the blacklist.
func (s *RevocationStore) IsRevoked(ctx context.Context, jti string) (bool, error) {
	ctx, span := s.tracer.Start(ctx, "SQLite.IsRevoked")
	defer span.End()
	start := time.Now()

	var exists int
	err := dbOrTx(ctx, s.db).QueryRowContext(ctx,
		`SELECT 1 FROM revoked_jtis WHERE jti = ?`, jti,
	).Scan(&exists)

	s.metrics.DBOperationDuration.Record(ctx, time.Since(start).Seconds(), dbAttrs("is_revoked"))

	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return false, err
	}
	return true, nil
}

// PurgeExpired removes expired JTI tracking and blacklist entries.
func (s *RevocationStore) PurgeExpired(ctx context.Context) (int64, error) {
	ctx, span := s.tracer.Start(ctx, "SQLite.PurgeExpired")
	defer span.End()
	start := time.Now()

	// A row is kept until its token can no longer verify (the verifier's
	// clock skew past exp); a denylist row dropped while the token still
	// verifies re-enables a revoked token. The cutoff is this host's clock.
	now := formatTime(crypto.VerifiableAfterCutoff(time.Now()))

	res1, err := dbOrTx(ctx, s.db).ExecContext(ctx,
		`DELETE FROM access_token_jtis WHERE expires_at < ?`, now,
	)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return 0, err
	}
	n1, _ := res1.RowsAffected()

	res2, err := dbOrTx(ctx, s.db).ExecContext(ctx,
		`DELETE FROM revoked_jtis WHERE expires_at < ?`, now,
	)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return n1, err
	}
	n2, _ := res2.RowsAffected()

	s.metrics.DBOperationDuration.Record(ctx, time.Since(start).Seconds(), dbAttrs("purge_expired"))

	total := n1 + n2
	if total > 0 {
		s.logger.InfoContext(ctx, "purged expired JTI entries",
			"tracking_deleted", n1,
			"blacklist_deleted", n2,
		)
	}
	return total, nil
}
