package activity

import (
	"context"

	"github.com/gi8lino/keycloak-warden/internal/application/query"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// ActivityReader validates activity queries before reading persisted state.
type ActivityReader struct {
	// Store supplies the read operations for this domain.
	Store ActivityReaderStore
}

// ActivityReaderStore reads the persisted activity data.
type ActivityReaderStore interface {
	Activity(context.Context, string, query.Query) (model.ActivityPage, error)
	Timeline(context.Context, string, query.Query) (model.TimelinePage, error)
}

// Activity selects one bounded chronological page, optionally scoped by decision ID.
func (s *ActivityReader) Activity(ctx context.Context, id string, page int) (model.ActivityPage, error) {
	bounds, err := query.NewQuery(page)
	if err != nil {
		return model.ActivityPage{}, err
	}

	if id != "" && !model.ValidID(id) {
		return model.ActivityPage{}, query.ErrInvalid
	}

	return s.Store.Activity(ctx, id, bounds)
}

// Timeline returns a bounded chronology for a stable decision identifier.
func (s *ActivityReader) Timeline(ctx context.Context, id string, page int) (model.TimelinePage, error) {
	bounds, err := query.NewQuery(page)
	if err != nil {
		return model.TimelinePage{}, err
	}

	return s.Store.Timeline(ctx, id, bounds)
}
