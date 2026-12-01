package serve

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/containeroo/httpkit/grace"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/application/enforcement"
	"github.com/gi8lino/keycloak-warden/internal/bootstrap"
	"github.com/gi8lino/keycloak-warden/internal/config"
	"github.com/gi8lino/keycloak-warden/internal/maintenance"
	"github.com/gi8lino/keycloak-warden/internal/sqlite"
)

// Options describes the resolved operational settings for one Warden server instance.
type Options struct {
	// ListenAddress selects the application HTTP listener.
	ListenAddress string
	// ManagementListenAddress selects the management HTTP listener.
	ManagementListenAddress string
	// Config contains detection rules and destination configuration.
	Config config.Config
	// ObserveOnly records hypothetical bans without invoking enforcement providers.
	ObserveOnly bool
	// RoutePrefix is prepended to application endpoints, but not management endpoints.
	RoutePrefix string
	// Database is the SQLite database path.
	Database string
	// SnitchSecret authenticates incoming Keycloak Snitch events.
	SnitchSecret string
	// AdminToken enables and authenticates administrative endpoints when set.
	AdminToken string
	// Logger handles Warden operational diagnostics.
	Logger *slog.Logger
	// AccessLog enables application HTTP access logging.
	AccessLog bool
	// MetricsEnabled enables management metrics and instrumentation.
	MetricsEnabled bool
	// Maintenance configures observation pruning and SQLite optimization.
	Maintenance maintenance.Schedule
	// IncidentRetention controls the lifetime of incident history and terminal notification deliveries.
	IncidentRetention time.Duration
	// Version labels the running build in metrics.
	Version string
}

// Validate checks operational settings before opening the database.
func (o Options) Validate() error {
	if err := o.Config.Validate(); err != nil {
		return err
	}
	if err := o.Maintenance.Validate(); err != nil {
		return err
	}
	if err := maintenance.ValidateIncidentRetention(o.IncidentRetention); err != nil {
		return err
	}

	return nil
}

// Run prepares the server dependencies and owns the database lifecycle.
func Run(parent context.Context, options Options) (err error) {
	if err := options.Validate(); err != nil {
		return err
	}

	protection, err := bans.NewProtection(options.Config.ProtectedIPs)
	if err != nil {
		return err
	}

	policy := bans.Policy{
		Protection:  protection,
		ObserveOnly: options.ObserveOnly,
	}

	ctx, stop := grace.SignalContext(parent)
	defer stop()

	store, err := sqlite.Open(ctx, options.Database)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, store.Close())
	}()

	// Preserve the roles of unfinished work when its last rule reference is removed.
	if err := bootstrap.ValidateAdmission(ctx, store, policy, time.Now()); err != nil {
		return err
	}
	managed, err := store.ManagedTargets(ctx)
	if err != nil {
		return err
	}
	pending, err := store.ManagedNotificationTargets(ctx)
	if err != nil {
		return err
	}
	enforcementNames := options.Config.EnforcementNames()
	notificationNames := options.Config.NotificationNames()
	for _, name := range managed {
		if !slices.Contains(enforcementNames, name) {
			return fmt.Errorf("enforcement destination %q has outstanding work; reconcile it before removing or changing its role", name)
		}
	}
	for _, name := range pending {
		if !slices.Contains(notificationNames, name) {
			return fmt.Errorf("notification destination %q has outstanding work; drain it before removing or changing its role", name)
		}
	}

	var destinations map[string]enforcement.Target
	var names []string
	if !options.ObserveOnly {
		selected, err := options.Config.Destinations.Select(enforcementNames)
		if err != nil {
			return err
		}
		destinations, names, err = bootstrap.Destinations(selected)
		if err != nil {
			return err
		}
	}

	selected, err := options.Config.Destinations.Select(notificationNames)
	if err != nil {
		return err
	}
	notificationTargets, err := bootstrap.Notifications(selected)
	if err != nil {
		return err
	}

	return execute(ctx, options, store, policy, destinations, names, notificationTargets)
}
