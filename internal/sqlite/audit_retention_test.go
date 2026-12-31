package sqlite

import (
	"testing"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/application/enforcement"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuditRetention(t *testing.T) {
	t.Parallel()
	t.Run("prunes old superseded history and keeps current retry state", func(t *testing.T) {
		t.Parallel()
		store := testStore(t)
		now := time.Now().UTC().Truncate(time.Millisecond)
		old := now.Add(-48 * time.Hour)
		record, err := bans.ApplyManualBan(t.Context(), store, "203.0.113.1", now.Add(time.Hour), "first", old, []string{"edge"}, nil)
		require.NoError(t, err)
		job, err := store.Next(t.Context(), old)
		require.NoError(t, err)
		require.NotNil(t, job)
		require.NoError(t, store.Finish(t.Context(), *job, nil, enforcement.AttemptLimit(3), old, time.Second))
		_, err = bans.ApplyManualBan(t.Context(), store, "203.0.113.1", now.Add(2*time.Hour), "second", now, []string{"edge"}, nil)
		require.NoError(t, err)
		_, err = store.db.Exec(`
UPDATE decision_revisions
SET changed_at = ?
WHERE revision = 1
`, old.UnixMilli())
		require.NoError(t, err)
		_, err = store.db.Exec(`
UPDATE source_changes
SET changed_at = ?
WHERE id = (
        SELECT MIN(id)
        FROM source_changes
    )
`, old.UnixMilli())
		require.NoError(t, err)
		_, pruneErr := store.Prune(t.Context(), now.Add(-24*time.Hour), now.Add(-24*time.Hour))
		require.NoError(t, pruneErr)
		var count int
		require.NoError(t, store.db.QueryRow("SELECT COUNT(*) FROM delivery_attempts").Scan(&count))
		assert.Zero(t, count)
		require.NoError(t, store.db.QueryRow("SELECT COUNT(*) FROM decision_revisions").Scan(&count))
		assert.Equal(t, 1, count)
		require.NoError(t, store.db.QueryRow("SELECT COUNT(*) FROM source_changes").Scan(&count))
		assert.Equal(t, 1, count)
		current, err := store.GetDecision(t.Context(), record.Decision.ID, now)
		require.NoError(t, err)
		assert.Equal(t, int64(2), current.Decision.Revision)
		job, err = store.Next(t.Context(), now)
		require.NoError(t, err)
		require.NotNil(t, job)
		assert.Equal(t, int64(2), job.Decision.Revision)
	})
	t.Run("retains current old histories and stable decision identity", func(t *testing.T) {
		t.Parallel()
		store := testStore(t)
		now := time.Now().UTC()
		record, err := bans.ApplyManualBan(t.Context(), store, "203.0.113.2", now.Add(time.Hour), "current", now, []string{"edge"}, nil)
		require.NoError(t, err)
		_, pruneErr := store.Prune(t.Context(), now.Add(time.Hour), now.Add(time.Hour))
		require.NoError(t, pruneErr)
		current, err := store.GetDecision(t.Context(), record.Decision.ID, now)
		require.NoError(t, err)
		assert.Len(t, current.CurrentDeliveries, 1)
		assert.Len(t, current.DeliveryHistory, 1)
	})
}
