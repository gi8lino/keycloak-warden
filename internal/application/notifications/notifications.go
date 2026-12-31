package notifications

import (
	"context"
	"fmt"

	"github.com/gi8lino/keycloak-warden/internal/application/query"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// HistoryStore supplies bounded, read-only incident delivery history.
type HistoryStore interface {
	// ListNotifications reads at most limit occurrence delivery records.
	ListNotifications(context.Context, string, int) ([]model.NotificationDelivery, error)
	// ListNotificationAttempts reads at most limit completed sends for a delivery.
	ListNotificationAttempts(context.Context, string, int64, int) ([]model.NotificationAttempt, error)
}

// HistoryService validates and paginates incident delivery queries.
type HistoryService struct {
	// store supplies the persisted notification projections.
	store HistoryStore
}

// NewHistoryService creates a read-only notification overview.
func NewHistoryService(store HistoryStore) *HistoryService {
	return &HistoryService{store: store}
}

// Deliveries returns one page of retained notification deliveries.
func (s *HistoryService) Deliveries(ctx context.Context, before string) (model.NotificationPage, error) {
	items, err := s.store.ListNotifications(ctx, before, query.PageSize+1)
	if err != nil {
		return model.NotificationPage{}, err
	}

	result := model.NotificationPage{Items: items}

	if len(items) > query.PageSize {
		result.Items = items[:query.PageSize]
		result.NextBeforeID = result.Items[query.PageSize-1].ID
	}

	return result, nil
}

// Attempts returns one page of recorded sends for a notification delivery.
func (s *HistoryService) Attempts(ctx context.Context, id string, before int64) (model.NotificationAttemptPage, error) {
	if before < 0 {
		return model.NotificationAttemptPage{}, fmt.Errorf("%w: invalid notification attempt selector", query.ErrInvalid)
	}

	items, err := s.store.ListNotificationAttempts(ctx, id, before, query.PageSize+1)
	if err != nil {
		return model.NotificationAttemptPage{}, err
	}

	result := model.NotificationAttemptPage{Items: items}

	if len(items) > query.PageSize {
		result.Items = items[:query.PageSize]
		result.NextBeforeNumber = int64(result.Items[query.PageSize-1].Number)
	}

	return result, nil
}
