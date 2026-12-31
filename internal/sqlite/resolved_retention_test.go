package sqlite

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/application/enforcement"
)

// releasedDecision creates an old release with an optional enforcement acknowledgement.
func releasedDecision(t *testing.T, store *Store, now time.Time, acknowledged bool) string {
	t.Helper()

	ctx := t.Context()
	old := now.Add(-48 * time.Hour)
	record, err := bans.ApplyManualBan(ctx, store, "203.0.113.42", old.Add(time.Hour), "test", old, []string{"edge"}, nil)
	require.NoError(t, err)
	_, err = bans.ReleaseSources(ctx, store, record.Decision.ID, old.Add(time.Minute), nil, nil)
	require.NoError(t, err)

	if acknowledged {
		job, err := store.Next(ctx, old.Add(time.Minute))
		require.NoError(t, err)
		require.NotNil(t, job)
		require.NoError(t, store.Finish(ctx, *job, nil, enforcement.AttemptLimit(3), old.Add(time.Minute), time.Second))
	}

	_, err = store.db.ExecContext(ctx, `UPDATE decision_revisions SET changed_at = ?`, old.UnixMilli())
	require.NoError(t, err)
	_, err = store.db.ExecContext(ctx, `UPDATE source_changes SET changed_at = ?`, old.UnixMilli())
	require.NoError(t, err)

	return record.Decision.ID
}

func TestResolvedRetention(t *testing.T) {
	t.Parallel()

	t.Run("removes acknowledged old decisions and creates new identity on reban", func(t *testing.T) {
		t.Parallel()

		store := testStore(t)
		now := time.Now().UTC()
		id := releasedDecision(t, store, now, true)
		cutoff := now.Add(-24 * time.Hour)

		deleted, err := store.Prune(t.Context(), cutoff, cutoff)
		require.NoError(t, err)
		assert.EqualValues(t, 1, deleted["decisions"])
		assert.EqualValues(t, 1, deleted["deliveries"])
		assert.EqualValues(t, 2, deleted["decision_revisions"])
		assert.EqualValues(t, 2, deleted["delivery_history"])
		assert.EqualValues(t, 1, deleted["delivery_attempts"])

		record, err := bans.ApplyManualBan(t.Context(), store, "203.0.113.42", now.Add(time.Hour), "new", now, []string{"edge"}, nil)
		require.NoError(t, err)
		assert.NotEqual(t, id, record.Decision.ID)
		assert.EqualValues(t, 1, record.Decision.Revision)
	})

	t.Run("preserves unacknowledged releases", func(t *testing.T) {
		t.Parallel()

		store := testStore(t)
		now := time.Now().UTC()
		id := releasedDecision(t, store, now, false)
		cutoff := now.Add(-24 * time.Hour)

		deleted, err := store.Prune(t.Context(), cutoff, cutoff)
		require.NoError(t, err)
		assert.Zero(t, deleted["decisions"])
		record, err := store.GetDecision(t.Context(), id, now)
		require.NoError(t, err)
		assert.Equal(t, id, record.Decision.ID)
	})

	t.Run("preserves recent delivery attempts", func(t *testing.T) {
		t.Parallel()

		store := testStore(t)
		now := time.Now().UTC()
		id := releasedDecision(t, store, now, true)
		_, err := store.db.ExecContext(t.Context(), `UPDATE delivery_attempts SET completed_at = ?`, now.UnixMilli())
		require.NoError(t, err)
		cutoff := now.Add(-24 * time.Hour)

		deleted, err := store.Prune(t.Context(), cutoff, cutoff)
		require.NoError(t, err)
		assert.Zero(t, deleted["decisions"])
		_, err = store.GetDecision(t.Context(), id, now)
		require.NoError(t, err)
	})

	t.Run("keeps generation cutoffs until old observations age out", func(t *testing.T) {
		t.Parallel()

		store := testStore(t)
		now := time.Now().UTC()
		id := releasedDecision(t, store, now, true)
		ctx := t.Context()
		_, err := store.db.ExecContext(ctx, `
INSERT INTO ban_generations
VALUES ('203.0.113.42', 'edge', 1)
`)
		require.NoError(t, err)
		_, err = store.db.ExecContext(ctx, `
INSERT INTO event_observations (source, event_id, ip, received, generation)
VALUES ('keycloak', 'old', '203.0.113.42', ?, 0)
`, now.UnixMilli())
		require.NoError(t, err)
		cutoff := now.Add(-24 * time.Hour)

		deleted, err := store.Prune(ctx, cutoff, cutoff)
		require.NoError(t, err)
		assert.Zero(t, deleted["ban_generations"])
		assert.Zero(t, deleted["decisions"])
		_, err = store.GetDecision(ctx, id, now)
		require.NoError(t, err)

		deleted, err = store.Prune(ctx, now, cutoff)
		require.NoError(t, err)
		assert.EqualValues(t, 1, deleted["ban_generations"])
		assert.EqualValues(t, 1, deleted["decisions"])
	})

	t.Run("keeps pending notification references", func(t *testing.T) {
		t.Parallel()

		store := testStore(t)
		now := time.Now().UTC()
		id := releasedDecision(t, store, now, true)
		ctx := t.Context()
		require.NoError(t, store.BindNotificationIdentities(ctx, map[string]string{"audit": "receiver"}))
		_, err := store.db.ExecContext(ctx, `
INSERT INTO notification_deliveries (id, occurrence_id, kind, destination, payload, next_at)
VALUES (
        'delivery',
        'occurrence',
        'manual-release',
        'audit',
        json_object('manual', json_object('decision', json_object('id', ?))),
        ?
    )
`, id, now.UnixMilli())
		require.NoError(t, err)
		cutoff := now.Add(-24 * time.Hour)

		deleted, err := store.Prune(ctx, cutoff, cutoff)
		require.NoError(t, err)
		assert.Zero(t, deleted["decisions"])
		assert.Zero(t, deleted["notification_deliveries"])
	})
}

func TestPruneDestinationIdentities(t *testing.T) {
	t.Parallel()

	t.Run("removes only retired unreferenced identities", func(t *testing.T) {
		t.Parallel()

		store := testStore(t)
		ctx := t.Context()
		require.NoError(t, store.BindTargetIdentities(ctx, map[string]string{"edge": "zone", "retired": "old"}))
		require.NoError(t, store.BindNotificationIdentities(ctx, map[string]string{"audit": "receiver", "retired": "old"}))
		require.NoError(t, store.ConfigureDestinations(ctx, map[string]string{"edge": "zone"}, map[string]string{"audit": "receiver"}, nil, func(enforcement.AttemptLimitReconciler) error { return nil }))

		var count int
		require.NoError(t, store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM target_identities`).Scan(&count))
		assert.Equal(t, 1, count)
		require.NoError(t, store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM notification_identities`).Scan(&count))
		assert.Equal(t, 1, count)
	})
}

func TestIncrementalVacuum(t *testing.T) {
	t.Parallel()

	t.Run("reclaims free pages on a fresh database", func(t *testing.T) {
		t.Parallel()

		store := testStore(t)
		ctx := t.Context()
		var mode, before, after int
		require.NoError(t, store.db.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&mode))
		require.Equal(t, 2, mode)
		_, err := store.db.ExecContext(ctx, `
CREATE TABLE vacuum_test (payload BLOB);

INSERT INTO vacuum_test
VALUES (zeroblob(1048576));

DELETE FROM vacuum_test
`)
		require.NoError(t, err)
		require.NoError(t, store.db.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&before))
		require.Positive(t, before)

		require.NoError(t, store.Optimize(ctx))
		require.NoError(t, store.db.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&after))
		assert.Less(t, after, before)
	})
}
