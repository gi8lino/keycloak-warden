package endpoint

import (
	"context"

	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// WorkerStatus supplies the aggregated read-only worker snapshot.
type WorkerStatus interface {
	// Snapshot gathers enforcement and maintenance state without changing schedules.
	Snapshot(context.Context) (model.Workers, error)
}
