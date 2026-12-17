package sqlite

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/detection"
	"github.com/gi8lino/keycloak-warden/internal/application/ingestion"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/retry"
	"github.com/gi8lino/keycloak-warden/pkg/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDestinationRouting verifies independent desired state and retry revisions.
func TestDestinationRouting(t *testing.T) {
	t.Parallel()

	t.Run("expiry releases only the elapsed destination", func(t *testing.T) {
		t.Parallel()

		store := openAtomicityStore(t)
		ctx := t.Context()
		now := time.Now().UTC().Truncate(time.Millisecond)
		ip := "203.0.113.40"

		first, err := bans.ApplyManualBan(ctx, store, ip, now.Add(15*time.Minute), "edge", now, []string{"edge"}, nil)
		require.NoError(t, err)
		edge, err := store.Next(ctx, now)
		require.NoError(t, err)
		require.NotNil(t, edge)
		require.NoError(t, store.Finish(ctx, *edge, nil, retry.DefaultMaxAttempts, now, 0))

		second, err := bans.ApplyManualBan(ctx, store, ip, now.Add(time.Hour), "firewall", now, []string{"firewall"}, nil)
		require.NoError(t, err)
		assert.Equal(t, first.Decision.ID, second.Decision.ID)
		firewall, err := store.Next(ctx, now)
		require.NoError(t, err)
		require.NotNil(t, firewall)
		assert.Equal(t, "firewall", firewall.Destination)

		_, err = bans.ExpireSources(ctx, store, now.Add(15*time.Minute))
		require.NoError(t, err)
		// A completion for an unchanged destination remains current after the IP-wide revision changes.
		require.NoError(t, store.Finish(ctx, *firewall, nil, retry.DefaultMaxAttempts, now.Add(15*time.Minute), 0))
		release, err := store.Next(ctx, now.Add(15*time.Minute))
		require.NoError(t, err)
		require.NotNil(t, release)
		assert.Equal(t, "edge", release.Destination)
		assert.Equal(t, model.DecisionUnbanned, release.Decision.State)
		require.NoError(t, store.Finish(ctx, *release, nil, retry.DefaultMaxAttempts, now.Add(15*time.Minute), 0))

		view, err := store.GetDecision(ctx, first.Decision.ID, now.Add(15*time.Minute))
		require.NoError(t, err)
		assert.Equal(t, model.DecisionBanned, view.Decision.State)
		require.Len(t, view.Deliveries, 2)
		assert.Equal(t, model.DecisionUnbanned, view.Deliveries[0].State)
		assert.Equal(t, firewall.Decision.Revision, view.Deliveries[1].DesiredRevision)
		assert.Equal(t, firewall.Decision.Revision, view.Deliveries[1].Revision)
		assert.Equal(t, now.Add(time.Hour), view.Deliveries[1].ExpiresAt)
	})
}

// TestManualNotifications verifies atomic admission of administrative occurrences.
func TestManualNotifications(t *testing.T) {
	t.Parallel()

	t.Run("ban and release produce independent occurrences", func(t *testing.T) {
		t.Parallel()

		store := openAtomicityStore(t)
		ctx := t.Context()
		now := time.Now().UTC().Truncate(time.Millisecond)
		require.NoError(t, store.BindNotificationIdentities(ctx, map[string]string{"ops": "identity"}))

		record, err := bans.ApplyManualBan(ctx, store, "203.0.113.41", now.Add(time.Hour), "investigation", now, []string{"edge"}, []string{"ops"})
		require.NoError(t, err)
		job, err := store.NextNotification(ctx, now)
		require.NoError(t, err)
		require.NotNil(t, job)
		assert.Equal(t, model.NotificationManualBan, job.Notification.Kind)
		require.NotNil(t, job.Notification.Manual)
		assert.Equal(t, "investigation", job.Notification.Manual.Reason)
		assert.Equal(t, []string{"edge"}, job.Notification.Manual.Destinations)
		assert.Nil(t, job.Notification.Incident)

		_, err = bans.ReleaseSources(ctx, store, record.Decision.ID, now.Add(time.Second), nil, []string{"ops"})
		require.NoError(t, err)
		items, err := store.ListNotifications(ctx, "", 10)
		require.NoError(t, err)
		require.Len(t, items, 2)
		assert.Equal(t, model.NotificationManualRelease, items[0].Kind)
		assert.Equal(t, model.NotificationManualBan, items[1].Kind)
		assert.NotEqual(t, items[0].OccurrenceID, items[1].OccurrenceID)
	})

	t.Run("failed notification admission rolls back the ban", func(t *testing.T) {
		t.Parallel()

		store := openAtomicityStore(t)
		ctx := t.Context()
		now := time.Now().UTC().Truncate(time.Millisecond)
		_, err := bans.ApplyManualBan(ctx, store, "203.0.113.42", now.Add(time.Hour), "investigation", now, []string{"edge"}, []string{"missing"})
		require.Error(t, err)
		active, err := store.ListActive(ctx, now)
		require.NoError(t, err)
		assert.Empty(t, active)
		job, err := store.Next(ctx, now)
		require.NoError(t, err)
		assert.Nil(t, job)
		select {
		case <-store.EnforcementWakeup():
			t.Fatal("rolled back ban woke enforcement")
		default:
		}
	})
}

// TestScopedRelease verifies independent source, generation and notification routing.
func TestScopedRelease(t *testing.T) {
	t.Parallel()

	t.Run("released target requires a fresh threshold while another target renews", func(t *testing.T) {
		t.Parallel()

		store := openAtomicityStore(t)
		ctx := t.Context()
		now := time.Now().UTC().Truncate(time.Millisecond)
		ip := "203.0.113.44"
		rule := ipRule(t, "scope", 2, time.Minute)
		rule.Actions.Ban.Destinations = []string{"edge", "firewall"}
		service, err := ingestion.New(store, []detection.Rule{rule}, bans.Policy{})
		require.NoError(t, err)

		process := func(id string, at time.Time) {
			t.Helper()
			_, err := service.Process(ctx, namedLogin(t, id, "hq", "user", ip, at), func() time.Time { return at })
			require.NoError(t, err)
		}
		process("first", now)
		process("second", now.Add(time.Second))
		active, err := store.ListActive(ctx, now.Add(time.Second))
		require.NoError(t, err)
		require.Len(t, active, 1)
		id := active[0].Decision.ID
		require.Len(t, active[0].Sources, 2)

		record, err := bans.ReleaseSources(ctx, store, id, now.Add(2*time.Second), []string{"edge"}, nil)
		require.NoError(t, err)
		require.Len(t, record.Sources, 1)
		assert.Equal(t, "firewall", record.Sources[0].Destination)
		assert.Equal(t, model.DecisionBanned, record.Decision.State)

		process("third", now.Add(3*time.Second))
		record, err = store.GetDecision(ctx, id, now.Add(3*time.Second))
		require.NoError(t, err)
		require.Len(t, record.Sources, 1)
		assert.Equal(t, "firewall", record.Sources[0].Destination)
		assert.Equal(t, now.Add(63*time.Second), record.Sources[0].ExpiresAt)

		process("fourth", now.Add(4*time.Second))
		record, err = store.GetDecision(ctx, id, now.Add(4*time.Second))
		require.NoError(t, err)
		require.Len(t, record.Sources, 2)
	})

	t.Run("manual override selects an otherwise unused destination and suppresses notification", func(t *testing.T) {
		t.Parallel()

		store := openAtomicityStore(t)
		ctx := t.Context()
		now := time.Now().UTC().Truncate(time.Millisecond)
		catalog := model.DestinationCatalog{
			Items: []model.Destination{
				{
					Name: "edge",
					Role: "enforcement",
				},
				{
					Name: "firewall",
					Role: "enforcement",
				},
				{
					Name: "ops",
					Role: "notification",
				},
			},
			Defaults: model.ManualRouting{
				Destinations: []string{"edge"},
				Notify:       []string{"ops"},
			},
		}
		admin, err := bans.NewAdminService(store, catalog, bans.Policy{})
		require.NoError(t, err)
		record, err := admin.BanManual(ctx, bans.ManualBanRequest{
			IP:           netip.MustParseAddr("203.0.113.45"),
			Duration:     time.Hour,
			Reason:       "investigation",
			Destinations: []string{"firewall"}, Notify: []string{},
		}, now)
		require.NoError(t, err)
		require.Len(t, record.Sources, 1)
		assert.Equal(t, "firewall", record.Sources[0].Destination)
		items, err := store.ListNotifications(ctx, "", 10)
		require.NoError(t, err)
		assert.Empty(t, items)
	})
}
