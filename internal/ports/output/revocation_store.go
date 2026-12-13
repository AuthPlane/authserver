package output

import (
	"context"
	"time"
)

// RevocationStore tracks revoked JWT token IDs (JTI blacklist)
// and maps JTIs to token families for bulk revocation.
type RevocationStore interface {
	// TrackJTI records that a JTI was issued for a given family with its expiry.
	TrackJTI(ctx context.Context, jti, familyID string, expiresAt time.Time) error

	// RevokeByFamily adds all JTIs belonging to a family to the blacklist,
	// and sets revoked_at on their issuance rows that do not have one.
	RevokeByFamily(ctx context.Context, familyID string) error

	// RevokeByUser adds every tracked access-token JTI of every family of
	// the user -- whatever the family's status -- to the blacklist, in one
	// statement. Idempotent, so safe to retry after a partial failure.
	RevokeByUser(ctx context.Context, userID string) error

	// RevokeByClient blacklists every tracked access-token JTI of every
	// family of a client, whatever the family's status, and sets
	// revoked_at on their issuance rows, in one transaction. Used before a
	// client is deleted: its families, and with them the record of their
	// JTIs, go with it. Idempotent.
	RevokeByClient(ctx context.Context, clientID string) error

	// RevokeJTI adds a single JTI to the blacklist until expiresAt, the
	// token's own exp, and sets revoked_at on its issuance row if unset. A
	// JTI already listed keeps the later of its two expiries. A zero or
	// pre-epoch expiresAt is refused.
	RevokeJTI(ctx context.Context, jti string, expiresAt time.Time) error

	// IsRevoked checks if a JTI is in the blacklist.
	IsRevoked(ctx context.Context, jti string) (bool, error)

	// PurgeExpired removes expired JTI tracking and blacklist entries.
	PurgeExpired(ctx context.Context) (int64, error)
}
