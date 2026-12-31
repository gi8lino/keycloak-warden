package enforcement

import (
	"context"
	"fmt"
	"strings"

	"github.com/gi8lino/keycloak-warden/internal/application/query"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// DeliveryReader validates enforcement queries before reading persisted state.
type DeliveryReader struct {
	// Store supplies the read operations for this domain.
	Store DeliveryReaderStore
}

// DeliveryReaderStore reads the persisted enforcement data.
type DeliveryReaderStore interface {
	DestinationHealth(context.Context) ([]model.DestinationHealth, error)
	ListDeliveries(context.Context, query.Query, model.DeliveryStatus, string) (model.DeliveryOverviewPage, error)
}

// Health returns aggregate current delivery counts.
func (s *DeliveryReader) Health(ctx context.Context) ([]model.DestinationHealth, error) {
	return s.Store.DestinationHealth(ctx)
}

// Deliveries returns current-revision destination progress, including failed releases.
func (s *DeliveryReader) Deliveries(
	ctx context.Context,
	page int,
	status model.DeliveryStatus,
	destination string,
) (model.DeliveryOverviewPage, error) {
	bounds, err := query.NewQuery(page)
	if err != nil {
		return model.DeliveryOverviewPage{}, err
	}

	if status != "" && !status.Current() {
		return model.DeliveryOverviewPage{}, fmt.Errorf("%w: unsupported delivery status", query.ErrInvalid)
	}

	if len(destination) > query.MaxDestinationLength ||
		strings.TrimSpace(destination) != destination ||
		strings.ContainsAny(destination, "\x00\r\n\t") {
		return model.DeliveryOverviewPage{}, fmt.Errorf("%w: invalid destination", query.ErrInvalid)
	}

	return s.Store.ListDeliveries(ctx, bounds, status, destination)
}
