package notifications

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/gi8lino/keycloak-warden/internal/application/query"
	"github.com/gi8lino/keycloak-warden/pkg/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// notificationQueryStore records requested pagination bounds and returns fixture rows.
type notificationQueryStore struct {
	// deliveries contains newest-first deliveries.
	deliveries []model.NotificationDelivery
	// attempts contains newest-first attempts.
	attempts []model.NotificationAttempt
	// beforeID records the requested delivery cursor.
	beforeID string
	// id records the requested delivery identity.
	id string
	// beforeNumber records the requested attempt cursor.
	beforeNumber int64
	// limit records the requested row count.
	limit int
	// err supplies a persistence failure.
	err error
}

// ListNotifications captures the requested delivery bounds.
func (s *notificationQueryStore) ListNotifications(_ context.Context, before string, limit int) ([]model.NotificationDelivery, error) {
	s.beforeID, s.limit = before, limit
	return s.deliveries, s.err
}

// ListNotificationAttempts captures the requested attempt bounds.
func (s *notificationQueryStore) ListNotificationAttempts(_ context.Context, id string, before int64, limit int) ([]model.NotificationAttempt, error) {
	s.id, s.beforeNumber, s.limit = id, before, limit
	return s.attempts, s.err
}

func TestNotificationPagination(t *testing.T) {
	t.Parallel()

	t.Run("uses the last returned delivery as the next cursor", func(t *testing.T) {
		t.Parallel()
		store := &notificationQueryStore{deliveries: make([]model.NotificationDelivery, query.PageSize+1)}
		for i := range store.deliveries {
			store.deliveries[i].ID = fmt.Sprintf("delivery-%d", i)
		}
		result, err := NewHistoryService(store).Deliveries(t.Context(), "previous")
		require.NoError(t, err)
		assert.Equal(t, "previous", store.beforeID)
		assert.Equal(t, query.PageSize+1, store.limit)
		require.Len(t, result.Items, query.PageSize)
		assert.Equal(t, store.deliveries[query.PageSize-1].ID, result.NextBeforeID)
	})

	t.Run("does not advertise an extra page at the exact limit", func(t *testing.T) {
		t.Parallel()
		store := &notificationQueryStore{deliveries: make([]model.NotificationDelivery, query.PageSize)}
		result, err := NewHistoryService(store).Deliveries(t.Context(), "")
		require.NoError(t, err)
		assert.Len(t, result.Items, query.PageSize)
		assert.Empty(t, result.NextBeforeID)
	})

	t.Run("uses the last returned attempt number as the exclusive cursor", func(t *testing.T) {
		t.Parallel()
		store := &notificationQueryStore{attempts: make([]model.NotificationAttempt, query.PageSize+1)}
		for i := range store.attempts {
			store.attempts[i].Number = 100 - i
		}
		result, err := NewHistoryService(store).Attempts(t.Context(), "delivery", 101)
		require.NoError(t, err)
		assert.Equal(t, "delivery", store.id)
		assert.EqualValues(t, 101, store.beforeNumber)
		assert.Equal(t, query.PageSize+1, store.limit)
		require.Len(t, result.Items, query.PageSize)
		assert.EqualValues(t, store.attempts[query.PageSize-1].Number, result.NextBeforeNumber)
	})

	t.Run("rejects a negative attempt cursor before persistence", func(t *testing.T) {
		t.Parallel()
		_, err := NewHistoryService(nil).Attempts(t.Context(), "delivery", -1)
		require.ErrorIs(t, err, query.ErrInvalid)
	})

	t.Run("propagates storage failures", func(t *testing.T) {
		t.Parallel()
		failure := errors.New("storage unavailable")
		service := NewHistoryService(&notificationQueryStore{err: failure})
		_, err := service.Deliveries(t.Context(), "")
		require.ErrorIs(t, err, failure)
		_, err = service.Attempts(t.Context(), "delivery", 0)
		require.ErrorIs(t, err, failure)
	})
}
