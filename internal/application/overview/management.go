package overview

import (
	"context"
	"github.com/gi8lino/keycloak-warden/pkg/model"
	"strings"
	"time"
)

// ManagementStore reads management lists in a consistent snapshot per request.
type ManagementStore interface {
	ManagedBans(context.Context, model.BanFilter, string, Query, time.Time) (model.BanPage, error)
	Activity(context.Context, string, Query) (model.ActivityPage, error)
}

// ManagedBans validates directory filters or selects a single retained decision.
func (s *Service) ManagedBans(ctx context.Context, f model.BanFilter, id string) (model.BanPage, error) {
	bounds, err := NewQuery(f.Page)
	if err != nil {
		return model.BanPage{}, err
	}
	if f.State == "" {
		f.State = "active"
	}
	if id != "" {
		if !model.ValidID(id) {
			return model.BanPage{}, ErrInvalid
		}
		f.State = "all"
	}
	switch f.State {
	case "active", "expired", "released", "all":
	default:
		return model.BanPage{}, ErrInvalid
	}
	if f.Source != "" && !model.SourceKind(f.Source).Valid() {
		return model.BanPage{}, ErrInvalid
	}
	if f.Enforcement != "" && f.Enforcement != "unknown" && !model.DeliveryStatus(f.Enforcement).Current() {
		return model.BanPage{}, ErrInvalid
	}
	if len(f.Search) > MaxDestinationLength || len(f.Destination) > MaxDestinationLength || strings.ContainsAny(f.Search+f.Destination, "\x00\n\r") {
		return model.BanPage{}, ErrInvalid
	}
	return s.store.ManagedBans(ctx, f, id, bounds, time.Now())
}

// Activity selects one bounded chronological page, optionally scoped by decision ID.
func (s *Service) Activity(ctx context.Context, id string, page int) (model.ActivityPage, error) {
	bounds, err := NewQuery(page)
	if err != nil {
		return model.ActivityPage{}, err
	}
	if id != "" && !model.ValidID(id) {
		return model.ActivityPage{}, ErrInvalid
	}
	return s.store.Activity(ctx, id, bounds)
}
