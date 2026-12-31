package sqlite

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/application/detection"
	"github.com/gi8lino/keycloak-warden/internal/application/enforcement"
	"github.com/gi8lino/keycloak-warden/internal/application/ingestion"
	"github.com/gi8lino/keycloak-warden/internal/application/notifications"
	"github.com/gi8lino/keycloak-warden/pkg/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// configureExpiryNotifications binds test identities and their opt-in policy.
func configureExpiryNotifications(t *testing.T, store *Store, resolved []string) {
	t.Helper()

	require.NoError(t, store.ConfigureDestinations(
		t.Context(),
		map[string]string{"edge": "zone", "firewall": "firewall"},
		map[string]string{"ops": "ops", "audit": "audit"},
		resolved,
		func(enforcement.AttemptLimitReconciler) error { return nil },
	))
}

// completeOccurrence acknowledges the next eligible occurrence and returns its payload.
func completeOccurrence(t *testing.T, store *Store, now time.Time) notifications.Job {
	t.Helper()

	job, err := store.NextNotification(t.Context(), now)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.NoError(t, store.FinishNotification(t.Context(), *job, notifications.Complete(*job, nil, 3, now, time.Second)))

	return *job
}

// assertNoOccurrence checks the queue without modifying it.
func assertNoOccurrence(t *testing.T, store *Store, now time.Time) {
	t.Helper()

	job, err := store.NextNotification(t.Context(), now)
	require.NoError(t, err)
	assert.Nil(t, job)
}

func TestExpiryNotifications(t *testing.T) {
	t.Parallel()

	t.Run("notifies only opted in recipients and persists subscriptions across restart", func(t *testing.T) {
		t.Parallel()

		ctx := t.Context()
		now := time.Now().UTC().Truncate(time.Millisecond)
		path := filepath.Join(t.TempDir(), "warden.db")
		store, err := Open(ctx, path)
		require.NoError(t, err)
		t.Cleanup(func() {
			if store != nil {
				assert.NoError(t, store.Close())
			}
		})
		configureExpiryNotifications(t, store, []string{"ops"})

		record, err := bans.ApplyManualBan(ctx, store, "203.0.113.42", now.Add(time.Minute), "test", now, []string{"edge"}, []string{"ops", "audit"})
		require.NoError(t, err)
		assert.Equal(t, model.NotificationManualBan, completeOccurrence(t, store, now).Notification.Kind)
		assert.Equal(t, model.NotificationManualBan, completeOccurrence(t, store, now).Notification.Kind)

		require.NoError(t, store.Close())
		store = nil
		store, err = Open(ctx, path)
		require.NoError(t, err)
		// A policy change affects new subscriptions only.
		configureExpiryNotifications(t, store, nil)
		_, err = bans.ExpireSources(ctx, store, now.Add(time.Minute))
		require.NoError(t, err)

		job := completeOccurrence(t, store, now.Add(time.Minute))
		assert.Equal(t, "ops", job.Destination)
		assert.Equal(t, model.NotificationBanExpired, job.Notification.Kind)
		require.NotNil(t, job.Notification.Expiry)
		assert.Equal(t, []string{"edge"}, job.Notification.Expiry.Destinations)
		assert.Equal(t, record.Decision.ID, job.Notification.Expiry.Decision.ID)
		assert.Equal(t, model.DecisionUnbanned, job.Notification.Expiry.Decision.State)
		assert.Nil(t, job.Notification.Manual)
		assert.Nil(t, job.Notification.Incident)

		_, err = bans.ExpireSources(ctx, store, now.Add(2*time.Minute))
		require.NoError(t, err)
		assertNoOccurrence(t, store, now.Add(2*time.Minute))
	})

	t.Run("overlapping automatic and manual sources retain the union until final expiry", func(t *testing.T) {
		t.Parallel()

		store := openAtomicityStore(t)
		ctx := t.Context()
		now := time.Now().UTC().Truncate(time.Millisecond)
		ip := "203.0.113.43"
		configureExpiryNotifications(t, store, []string{"ops", "audit"})
		rule := ipRule(t, "ban", 1, time.Minute)
		rule.Actions.Ban.Destinations = []string{"edge"}
		rule.Actions.Notify = []string{"ops"}
		service, err := ingestion.New(store, []detection.Rule{rule}, bans.Policy{})
		require.NoError(t, err)

		_, err = service.Process(ctx, namedLogin(t, "event", "hq", "user", ip, now), func() time.Time { return now })
		require.NoError(t, err)
		assert.Equal(t, model.NotificationIncident, completeOccurrence(t, store, now).Notification.Kind)
		_, err = bans.ApplyManualBan(ctx, store, ip, now.Add(2*time.Minute), "extend", now, []string{"edge"}, []string{"ops", "audit"})
		require.NoError(t, err)
		completeOccurrence(t, store, now)
		completeOccurrence(t, store, now)

		_, err = bans.ExpireSources(ctx, store, now.Add(time.Minute))
		require.NoError(t, err)
		assertNoOccurrence(t, store, now.Add(time.Minute))
		_, err = bans.ExpireSources(ctx, store, now.Add(2*time.Minute))
		require.NoError(t, err)

		first := completeOccurrence(t, store, now.Add(2*time.Minute))
		second := completeOccurrence(t, store, now.Add(2*time.Minute))
		assert.Equal(t, model.NotificationBanExpired, first.Notification.Kind)
		assert.Equal(t, first.Notification.ID, second.Notification.ID)
		assert.ElementsMatch(t, []string{"ops", "audit"}, []string{first.Destination, second.Destination})
		assertNoOccurrence(t, store, now.Add(2*time.Minute))
	})

	t.Run("partial expiry notifies only its own recipients", func(t *testing.T) {
		t.Parallel()

		store := openAtomicityStore(t)
		ctx := t.Context()
		now := time.Now().UTC().Truncate(time.Millisecond)
		ip := "203.0.113.44"
		configureExpiryNotifications(t, store, []string{"ops", "audit"})

		_, err := bans.ApplyManualBan(ctx, store, ip, now.Add(time.Minute), "edge", now, []string{"edge"}, []string{"ops"})
		require.NoError(t, err)
		_, err = bans.ApplyManualBan(ctx, store, ip, now.Add(2*time.Minute), "firewall", now, []string{"firewall"}, []string{"audit"})
		require.NoError(t, err)
		completeOccurrence(t, store, now)
		completeOccurrence(t, store, now)

		_, err = bans.ExpireSources(ctx, store, now.Add(time.Minute))
		require.NoError(t, err)
		job := completeOccurrence(t, store, now.Add(time.Minute))
		assert.Equal(t, "ops", job.Destination)
		require.NotNil(t, job.Notification.Expiry)
		assert.Equal(t, []string{"edge"}, job.Notification.Expiry.Destinations)
		assert.Equal(t, model.DecisionBanned, job.Notification.Expiry.Decision.State)
		assertNoOccurrence(t, store, now.Add(time.Minute))

		_, err = bans.ExpireSources(ctx, store, now.Add(2*time.Minute))
		require.NoError(t, err)
		job = completeOccurrence(t, store, now.Add(2*time.Minute))
		assert.Equal(t, "audit", job.Destination)
		require.NotNil(t, job.Notification.Expiry)
		assert.Equal(t, []string{"firewall"}, job.Notification.Expiry.Destinations)
		assert.Equal(t, model.DecisionUnbanned, job.Notification.Expiry.Decision.State)
	})

	t.Run("manual release consumes subscriptions without sending expiry", func(t *testing.T) {
		t.Parallel()

		store := openAtomicityStore(t)
		ctx := t.Context()
		now := time.Now().UTC().Truncate(time.Millisecond)
		configureExpiryNotifications(t, store, []string{"ops"})
		record, err := bans.ApplyManualBan(ctx, store, "203.0.113.45", now.Add(time.Minute), "test", now, []string{"edge"}, []string{"ops"})
		require.NoError(t, err)
		completeOccurrence(t, store, now)
		require.ErrorContains(t, store.BindNotificationIdentities(ctx, map[string]string{"ops": "changed"}), "expiry subscriptions")

		_, err = bans.ReleaseSources(ctx, store, record.Decision.ID, now.Add(time.Second), nil, []string{"ops"})
		require.NoError(t, err)
		assert.Equal(t, model.NotificationManualRelease, completeOccurrence(t, store, now.Add(time.Second)).Notification.Kind)
		_, err = bans.ExpireSources(ctx, store, now.Add(time.Minute))
		require.NoError(t, err)
		assertNoOccurrence(t, store, now.Add(time.Minute))
		require.NoError(t, store.BindNotificationIdentities(ctx, map[string]string{"ops": "changed"}))
	})

	t.Run("new ban after deadline records expiration before the new occurrence", func(t *testing.T) {
		t.Parallel()

		store := openAtomicityStore(t)
		ctx := t.Context()
		now := time.Now().UTC().Truncate(time.Millisecond)
		ip := "203.0.113.46"
		configureExpiryNotifications(t, store, []string{"ops", "audit"})
		_, err := bans.ApplyManualBan(ctx, store, ip, now.Add(time.Minute), "first", now, []string{"edge"}, []string{"ops"})
		require.NoError(t, err)
		completeOccurrence(t, store, now)

		later := now.Add(time.Minute)
		_, err = bans.ApplyManualBan(ctx, store, ip, later.Add(time.Minute), "second", later, []string{"edge"}, []string{"audit"})
		require.NoError(t, err)
		first := completeOccurrence(t, store, later)
		second := completeOccurrence(t, store, later)
		assert.Equal(t, model.NotificationBanExpired, first.Notification.Kind)
		assert.Equal(t, "ops", first.Destination)
		assert.Equal(t, model.NotificationManualBan, second.Notification.Kind)
		assert.Equal(t, "audit", second.Destination)

		_, err = bans.ExpireSources(ctx, store, later.Add(time.Minute))
		require.NoError(t, err)
		assert.Equal(t, "audit", completeOccurrence(t, store, later.Add(time.Minute)).Destination)
		assertNoOccurrence(t, store, later.Add(time.Minute))
	})

	t.Run("failed expiry admission rolls back release and subscription consumption", func(t *testing.T) {
		t.Parallel()

		store := openAtomicityStore(t)
		ctx := t.Context()
		now := time.Now().UTC().Truncate(time.Millisecond)
		configureExpiryNotifications(t, store, []string{"ops"})
		_, err := bans.ApplyManualBan(ctx, store, "203.0.113.47", now.Add(time.Minute), "test", now, []string{"edge"}, []string{"ops"})
		require.NoError(t, err)
		completeOccurrence(t, store, now)
		_, err = store.db.ExecContext(ctx, `
CREATE TRIGGER fail_expiry
BEFORE INSERT ON notification_deliveries
WHEN NEW.kind = 'ban-expired'
BEGIN
    SELECT RAISE(ABORT, 'expiry failure');
END
`)
		require.NoError(t, err)

		_, err = bans.ExpireSources(ctx, store, now.Add(time.Minute))
		require.ErrorContains(t, err, "expiry failure")
		var state model.DecisionState
		require.NoError(t, store.db.QueryRowContext(ctx, `
SELECT state
FROM deliveries
WHERE destination = 'edge'
`).Scan(&state))
		assert.Equal(t, model.DecisionBanned, state)
		var count int
		require.NoError(t, store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM expiry_recipients`).Scan(&count))
		assert.Equal(t, 1, count)
		_, err = store.db.ExecContext(ctx, `DROP TRIGGER fail_expiry`)
		require.NoError(t, err)

		_, err = bans.ExpireSources(ctx, store, now.Add(time.Minute))
		require.NoError(t, err)
		assert.Equal(t, model.NotificationBanExpired, completeOccurrence(t, store, now.Add(time.Minute)).Notification.Kind)
	})
}
