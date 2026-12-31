// Package server composes application routes and independent operational endpoints.
package server

import (
	"log/slog"

	appkithttpserver "github.com/containeroo/appkit/httpserver"

	"github.com/containeroo/tinyflags"
	"github.com/gi8lino/keycloak-warden/internal/application/detection"
	"github.com/gi8lino/keycloak-warden/internal/http/endpoint"
)

// Config supplies HTTP presentation, authentication, and operational dependencies.
type Config struct {
	// AccessLog enables request access logging when true.
	AccessLog bool
	// MetricsEnabled exposes Prometheus metrics and enables request instrumentation.
	MetricsEnabled bool
	// Metrics supplies Prometheus exposition and HTTP request instrumentation when enabled.
	Metrics endpoint.Metrics
	// RoutePrefix is the normalized deployment path, empty at root.
	RoutePrefix string
	// Secret verifies signatures on incoming Snitch events.
	Secret tinyflags.Secret
	// AdminToken enables and authenticates the administrative API.
	AdminToken tinyflags.Secret
	// Rules contains the enabled rules passed to ingestion.
	Rules []detection.Rule
	// BanAdmin performs validated ban administration.
	BanAdmin endpoint.BanAdministration
	// Overview exposes authenticated cross-decision read-only listings.
	Overview endpoint.OverviewQueries
	// Retry exposes explicit delivery retry operations.
	Retry endpoint.RetryOperations
	// Operations exposes operational read projections.
	Operations endpoint.OperationalQueries
	// Maintenance exposes authenticated manual maintenance and status.
	Maintenance endpoint.MaintenanceOperations
	// Notifications exposes occurrence delivery history.
	Notifications endpoint.NotificationQueries
	// NotificationRetry exposes explicit occurrence retries.
	NotificationRetry endpoint.NotificationRetries
	// Workers reports enforcement and maintenance worker state to administrators.
	Workers endpoint.WorkerStatus
	// Logger records request failures and optional access logs.
	Logger *slog.Logger
	// Processor validates and persists authenticated security events.
	Processor endpoint.EventProcessor
	// Readiness checks availability of the persistent store.
	Readiness endpoint.ReadinessProber
	// EnforcementDone closes when the enforcement worker stops; nil means the worker is unavailable.
	EnforcementDone <-chan struct{}
	// NotificationDone closes when the optional notification worker stops.
	NotificationDone <-chan struct{}
}

// New constructs two independent handler trees with separate listener lifetimes.
func New(config Config) appkithttpserver.Handlers {
	return appkithttpserver.New(appkithttpserver.Config{
		Application: newApplication(config),
		Management:  newManagement(config),
		RoutePrefix: config.RoutePrefix,
	})
}
