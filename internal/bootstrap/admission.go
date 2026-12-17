package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/destinations"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// AdmissionState describes the persisted enforcement work relevant to startup safety.
type AdmissionState interface {
	// ManagedTargets returns destinations with existing enforcement obligations.
	ManagedTargets(context.Context) ([]string, error)
	// ListActive returns currently effective bans.
	ListActive(context.Context, time.Time) ([]model.Record, error)
}

// ValidateAdmission refuses a mode or protection change that would abandon existing enforcement.
func ValidateAdmission(ctx context.Context, state AdmissionState, policy bans.Policy, now time.Time) error {
	if policy.ObserveOnly {
		if err := validateObserveOnly(ctx, state); err != nil {
			return err
		}
	}

	if !policy.ObserveOnly && policy.Protection.Empty() {
		return nil
	}

	active, err := state.ListActive(ctx, now)
	if err != nil {
		return err
	}

	for _, record := range active {
		address, err := netip.ParseAddr(record.Decision.IP)
		if err != nil {
			return fmt.Errorf("invalid persisted decision IP: %w", err)
		}

		if policy.ObserveOnly || policy.Protection.Contains(address) {
			return fmt.Errorf("release and reconcile existing ban %s before enabling protection or observation mode", record.Decision.IP)
		}
	}

	return nil
}

// DestinationObligations describes persisted work that constrains destination reconfiguration.
type DestinationObligations interface {
	// ManagedTargets lists destinations with unfinished enforcement work.
	ManagedTargets(context.Context) ([]string, error)
	// ManagedNotificationTargets lists destinations with unfinished notifications or subscriptions.
	ManagedNotificationTargets(context.Context) ([]string, error)
}

// ValidateDestinationRoles prevents startup from abandoning unfinished work when destination roles change.
func ValidateDestinationRoles(ctx context.Context, state DestinationObligations, catalog *destinations.Catalog) error {
	managed, err := state.ManagedTargets(ctx)
	if err != nil {
		return err
	}

	pending, err := state.ManagedNotificationTargets(ctx)
	if err != nil {
		return err
	}

	enforcementNames := catalog.NamesFor(destinations.Enforcement)
	notificationNames := catalog.NamesFor(destinations.Notification)

	for _, name := range managed {
		if !slices.Contains(enforcementNames, name) {
			return fmt.Errorf("enforcement destination %q has outstanding work; reconcile it before removing or changing its role", name)
		}
	}
	for _, name := range pending {
		if !slices.Contains(notificationNames, name) {
			return fmt.Errorf("notification destination %q has outstanding work; release subscribed bans and drain deliveries before removing or changing its role", name)
		}
	}

	return nil
}

// validateObserveOnly refuses observation mode while enforcement obligations remain.
func validateObserveOnly(ctx context.Context, state AdmissionState) error {
	managed, err := state.ManagedTargets(ctx)
	if err != nil {
		return err
	}

	if len(managed) > 0 {
		return errors.New("observe-only requires all existing bans and releases to be reconciled first")
	}

	return nil
}
