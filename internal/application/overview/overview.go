// Package overview wires the domain readers used by administrative endpoints.
package overview

import (
	"errors"

	"github.com/gi8lino/keycloak-warden/internal/application/activity"
	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/application/detection"
	"github.com/gi8lino/keycloak-warden/internal/application/enforcement"
)

// Store combines the read capabilities provided by SQLite.
type Store interface {
	bans.BanReaderStore
	activity.ActivityReaderStore
	enforcement.DeliveryReaderStore
	detection.IncidentReaderStore
}

// Service exposes domain readers over the same persistence layer.
type Service struct {
	bans.BanReader
	activity.ActivityReader
	enforcement.DeliveryReader
	detection.IncidentReader
}

// NewService connects each domain to its read operations.
func NewService(store Store) (*Service, error) {
	if store == nil {
		return nil, errors.New("overview store is required")
	}

	return &Service{
		BanReader:      bans.BanReader{Store: store},
		ActivityReader: activity.ActivityReader{Store: store},
		DeliveryReader: enforcement.DeliveryReader{Store: store},
		IncidentReader: detection.IncidentReader{Store: store},
	}, nil
}
