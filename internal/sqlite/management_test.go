package sqlite

import (
	"fmt"
	"testing"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/application/notifications"
	"github.com/gi8lino/keycloak-warden/internal/application/overview"
	"github.com/gi8lino/keycloak-warden/internal/application/query"
	"github.com/gi8lino/keycloak-warden/pkg/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestManagementDirectory(t *testing.T) {
	t.Parallel()
	store := testStore(t)
	ctx := t.Context()
	svc, err := overview.NewService(store)
	require.NoError(t, err)
	now := time.Now().UTC()
	for i := range 21 {
		_, err := bans.ApplyManualBan(ctx, store, fmt.Sprintf("203.0.113.%d", i), now.Add(time.Hour), "Operator review", now, []string{"edge"}, nil)
		require.NoError(t, err)
	}
	f := model.BanFilter{Page: 1, Search: "REVIEW", Destination: "edge", Source: "manual", Enforcement: "pending"}
	page, err := svc.ManagedBans(ctx, f)
	require.NoError(t, err)
	require.Len(t, page.Items, 20)
	require.Equal(t, 2, page.NextPage)
	f.Page = page.NextPage
	last, err := svc.ManagedBans(ctx, f)
	require.NoError(t, err)
	require.Len(t, last.Items, 1)
	assert.Zero(t, last.NextPage)
	id := last.Items[0].Decision.ID
	activity, err := svc.Activity(ctx, id, 1)
	require.NoError(t, err)
	require.NotEmpty(t, activity.Items)
	for _, e := range activity.Items {
		assert.Equal(t, id, e.DecisionID)
	}
	f.Page = 1
	f.Search = "%"
	literal, err := svc.ManagedBans(ctx, f)
	require.NoError(t, err)
	assert.Empty(t, literal.Items)
	_, err = svc.ManagedBans(ctx, model.BanFilter{Page: 1, State: "other"})
	assert.ErrorIs(t, err, query.ErrInvalid)
	_, err = svc.Activity(ctx, "bad", 1)
	assert.ErrorIs(t, err, query.ErrInvalid)
}

func TestManagementIncidentContext(t *testing.T) {
	t.Parallel()
	store := openAtomicityStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Millisecond)
	job := queueIncident(t, store, now)
	require.NoError(t, store.FinishNotification(ctx, job, notifications.Complete(job, nil, 1, now, time.Second)))
	svc, err := overview.NewService(store)
	require.NoError(t, err)
	// Activity must not depend on the outbound webhook representation.
	_, err = store.db.ExecContext(ctx, `
UPDATE notification_deliveries
SET payload = '{}'
WHERE id = ?
`, job.ID)
	require.NoError(t, err)

	global, err := svc.Activity(ctx, "", 1)
	require.NoError(t, err)
	var actions []string
	for _, e := range global.Items {
		if e.Kind == model.TimelineNotification {
			actions = append(actions, e.Action)
			assert.Equal(t, job.ID, e.Reference)
			assert.Equal(t, job.Notification.Incident.IP, e.IP)
			if e.Action == "queued" {
				assert.Equal(t, job.Notification.At.UnixMilli(), e.At.UnixMilli())
			}
		}
	}
	assert.ElementsMatch(t, []string{"queued", "delivered"}, actions)
	record, err := bans.ApplyManualBan(ctx, store, "203.0.113.1", now.Add(time.Hour), "review", now, []string{"edge"}, nil)
	require.NoError(t, err)
	f := model.BanFilter{Page: 1, Search: "hq"}
	page, err := svc.ManagedBans(ctx, f)
	require.NoError(t, err)
	assert.Empty(t, page.Items, "an unrelated incident shares this IP")
	_, err = store.db.ExecContext(ctx, "UPDATE incidents SET decision_id = ?", record.Decision.ID)
	require.NoError(t, err)
	page, err = svc.ManagedBans(ctx, f)
	require.NoError(t, err)
	require.Len(t, page.Items, 1)
	assert.Equal(t, "hq", page.Items[0].RealmID)

	details, err := store.BanDetails(ctx, record.Decision.ID, time.Now())
	require.NoError(t, err)
	require.NotNil(t, details.Incident)
	assert.Equal(t, "hq", details.Incident.RealmID)
	assert.Equal(t, page.Items[0].Decision.ID, details.Decision.ID)
}

func TestUnifiedReview(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store := openAtomicityStore(t)
	svc, err := overview.NewService(store)
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Millisecond)
	job := queueIncident(t, store, now)
	record, err := bans.ApplyManualBan(ctx, store, "203.0.113.1", now.Add(time.Hour), "operator", now, []string{"edge"}, nil)
	require.NoError(t, err)

	page, err := svc.ManagedBans(ctx, model.BanFilter{Page: 1, State: "overview"})
	require.NoError(t, err)
	require.Len(t, page.Items, 2)
	recorded, err := svc.ManagedBans(ctx, model.BanFilter{Page: 1, State: "recorded", Search: "hq"})
	require.NoError(t, err)
	require.Len(t, recorded.Items, 1)
	item := recorded.Items[0]
	require.Empty(t, item.Decision.ID)
	require.NotEmpty(t, item.RecordedID)

	review, err := svc.Review(ctx, item.RecordedID, 1)
	require.NoError(t, err)
	require.Nil(t, review.Ban)
	require.NotNil(t, review.Recorded)
	require.Len(t, review.Timeline.Items, 2)
	refs := []string{review.Timeline.Items[0].Reference, review.Timeline.Items[1].Reference}
	assert.ElementsMatch(t, []string{job.ID, item.RecordedID}, refs)

	review, err = svc.Review(ctx, record.Decision.ID, 1)
	require.NoError(t, err)
	require.NotNil(t, review.Ban)
	assert.Nil(t, review.Recorded)
	require.NotEmpty(t, review.Timeline.Items)
	for _, event := range review.Timeline.Items {
		assert.Equal(t, record.Decision.ID, event.DecisionID)
	}
	_, err = svc.Review(ctx, "invalid", 1)
	assert.ErrorIs(t, err, query.ErrInvalid)
}
