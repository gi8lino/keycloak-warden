package detection

import (
	"context"
	"fmt"

	"github.com/gi8lino/keycloak-warden/internal/application/query"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// IncidentReader validates detection queries before reading persisted state.
type IncidentReader struct {
	// Store supplies the read operations for this domain.
	Store IncidentReaderStore
}

// IncidentReaderStore reads the persisted detection data.
type IncidentReaderStore interface {
	Incidents(context.Context, IncidentQuery) (model.IncidentPage, error)
}

// IncidentQuery selects a bounded newest-first incident page.
type IncidentQuery struct {
	// BeforeID excludes the previous page and all newer records; empty starts at the newest.
	BeforeID string
	// Rule optionally filters the detection policy name.
	Rule string
	// Kind optionally filters the event category.
	Kind string
}

// Incidents returns recorded rule occurrences using a stable ID cursor.
func (s *IncidentReader) Incidents(ctx context.Context, filter IncidentQuery) (model.IncidentPage, error) {
	if filter.Kind != "" && !model.EventKind(filter.Kind).Valid() {
		return model.IncidentPage{}, fmt.Errorf("%w: unsupported event category", query.ErrInvalid)
	}

	return s.Store.Incidents(ctx, filter)
}
