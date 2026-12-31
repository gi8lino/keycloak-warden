package bans

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/query"
	"github.com/gi8lino/keycloak-warden/internal/ipaddress"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// BanReader validates bans queries before reading persisted state.
type BanReader struct {
	// Store supplies the read operations for this domain.
	Store BanReaderStore
}

// BanReaderStore reads the persisted bans data.
type BanReaderStore interface {
	Review(context.Context, string, query.Query, time.Time) (model.Review, error)
	ManagedBans(context.Context, model.BanFilter, query.Query, time.Time) (model.BanPage, error)
	BanDetails(context.Context, string, time.Time) (model.BanDetails, error)
	ListRevisions(context.Context, query.Query, string, model.DecisionState) (model.RevisionPage, error)
}

// ManagedBans validates directory filters.
func (s *BanReader) ManagedBans(ctx context.Context, f model.BanFilter) (model.BanPage, error) {
	bounds, err := query.NewQuery(f.Page)
	if err != nil {
		return model.BanPage{}, err
	}

	if f.State == "" {
		f.State = "active"
	}

	switch f.State {
	case "active", "expired", "released", "all", "overview", "recorded":
	default:
		return model.BanPage{}, query.ErrInvalid
	}

	if f.Source != "" && !model.SourceKind(f.Source).Valid() {
		return model.BanPage{}, query.ErrInvalid
	}

	if !validEnforcementFilter(f.Enforcement) {
		return model.BanPage{}, query.ErrInvalid
	}

	if !validBanFilterText(f.Search) || !validBanFilterText(f.Destination) {
		return model.BanPage{}, query.ErrInvalid
	}

	return s.Store.ManagedBans(ctx, f, bounds, time.Now())
}

// validEnforcementFilter accepts current delivery states and bans without a known status.
func validEnforcementFilter(value string) bool {
	switch value {
	case "", "unknown":
		return true
	}

	return model.DeliveryStatus(value).Current()
}

// validBanFilterText checks the byte limit and rejects NUL and line breaks.
func validBanFilterText(value string) bool {
	return len(value) <= query.MaxDestinationLength && !strings.ContainsAny(value, "\x00\n\r")
}

// Details reads one retained decision using a single evaluation time.
func (s *BanReader) Details(ctx context.Context, id string) (model.BanDetails, error) {
	if !model.ValidID(id) {
		return model.BanDetails{}, query.ErrInvalid
	}

	return s.Store.BanDetails(ctx, id, time.Now())
}

// Revisions returns immutable decision transitions, including releases and extensions.
func (s *BanReader) Revisions(
	ctx context.Context,
	page int,
	ip string,
	state model.DecisionState,
) (model.RevisionPage, error) {
	return s.RevisionsThrough(ctx, page, ip, state, 0)
}

// RevisionsThrough pins numbered pages to the original journal insertion boundary.
func (s *BanReader) RevisionsThrough(
	ctx context.Context,
	page int,
	ip string,
	state model.DecisionState,
	through int64,
) (model.RevisionPage, error) {
	if through < 0 {
		return model.RevisionPage{}, fmt.Errorf("%w: invalid history sequence", query.ErrInvalid)
	}

	bounds, err := query.NewQuery(page)
	if err != nil {
		return model.RevisionPage{}, err
	}

	if state != "" && !state.Valid() {
		return model.RevisionPage{}, fmt.Errorf("%w: unsupported decision state", query.ErrInvalid)
	}

	if ip != "" {
		address, err := ipaddress.ParseUnicast(strings.TrimSpace(ip))
		if err != nil {
			return model.RevisionPage{}, fmt.Errorf("%w: invalid IP address", query.ErrInvalid)
		}

		ip = address.String()
	}

	bounds.ThroughSequence = through

	return s.Store.ListRevisions(ctx, bounds, ip, state)
}

// Review validates the record and page before loading its snapshot.
func (s *BanReader) Review(ctx context.Context, id string, page int) (model.Review, error) {
	if !model.ValidID(id) {
		return model.Review{}, query.ErrInvalid
	}

	bounds, err := query.NewQuery(page)
	if err != nil {
		return model.Review{}, err
	}

	return s.Store.Review(ctx, id, bounds, time.Now())
}
