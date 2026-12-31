package server

import (
	"net/http"

	httpkitmiddleware "github.com/containeroo/httpkit/middleware"

	"github.com/gi8lino/keycloak-warden/internal/http/endpoint"
	"github.com/gi8lino/keycloak-warden/internal/http/middleware"
	"github.com/gi8lino/keycloak-warden/internal/maintenance"
)

// registerAdminRoutes exposes administrative endpoints only when an administrator token is configured.
func registerAdminRoutes(mux *http.ServeMux, config Config) {
	if config.AdminToken.IsZero() {
		return
	}

	guard := middleware.AuthenticateAdmin(config.AdminToken.Reveal())
	registerBanRoutes(mux, config, guard)
	registerDeliveryRoutes(mux, config, guard)
	registerNotificationRoutes(mux, config, guard)
	registerOperationalRoutes(mux, config, guard)
}

// registerBanRoutes registers decision inspection and manual ban operations.
func registerBanRoutes(mux *http.ServeMux, config Config, guard httpkitmiddleware.Middleware) {
	if config.BanAdmin == nil {
		return
	}

	mux.Handle("GET /configuration", httpkitmiddleware.Chain(endpoint.Configuration(config.BanAdmin, config.Rules), guard))
	mux.Handle("GET /destinations", httpkitmiddleware.Chain(endpoint.Destinations(config.BanAdmin), guard))

	mux.Handle("POST /bans", httpkitmiddleware.Chain(
		endpoint.CreateBan(config.BanAdmin, config.Logger),
		guard,
	))
	mux.Handle("GET /bans", httpkitmiddleware.Chain(
		endpoint.ListBans(config.BanAdmin, config.Logger),
		guard,
	))
	mux.Handle("GET /bans/{id}", httpkitmiddleware.Chain(
		endpoint.GetBan(config.BanAdmin, config.Logger),
		guard,
	))
	mux.Handle("POST /bans/{id}/release", httpkitmiddleware.Chain(
		endpoint.ReleaseBan(config.BanAdmin, config.Logger),
		guard,
	))
}

// registerDeliveryRoutes registers enforcement retry and cross-decision delivery queries.
func registerDeliveryRoutes(mux *http.ServeMux, config Config, guard httpkitmiddleware.Middleware) {
	if config.Retry != nil {
		mux.Handle("POST /deliveries/retry", httpkitmiddleware.Chain(
			endpoint.RetryDelivery(config.Retry, config.Logger),
			guard,
		))
	}

	if config.Overview != nil {
		mux.Handle("GET /decisions/history", httpkitmiddleware.Chain(
			endpoint.DecisionHistory(config.Overview, config.Logger),
			guard,
		))
		mux.Handle("GET /deliveries", httpkitmiddleware.Chain(
			endpoint.DeliveryOverview(config.Overview, config.Logger),
			guard,
		))
	}
}

// registerNotificationRoutes registers notification history and retry operations.
func registerNotificationRoutes(mux *http.ServeMux, config Config, guard httpkitmiddleware.Middleware) {
	if config.Notifications != nil {
		mux.Handle("GET /notifications", httpkitmiddleware.Chain(
			endpoint.NotificationHistory(config.Notifications, config.Logger),
			guard,
		))
		mux.Handle("GET /notifications/{id}/attempts", httpkitmiddleware.Chain(
			endpoint.NotificationAttempts(config.Notifications, config.Logger),
			guard,
		))
	}

	if config.NotificationRetry != nil {
		mux.Handle("POST /notifications/{id}/retry", httpkitmiddleware.Chain(
			endpoint.RetryNotification(config.NotificationRetry, config.Logger),
			guard,
		))
	}
}

// registerOperationalRoutes registers incident, maintenance and worker diagnostics.
func registerOperationalRoutes(mux *http.ServeMux, config Config, guard httpkitmiddleware.Middleware) {
	if config.Operations != nil {
		for _, path := range []string{"GET /management/bans", "GET /management/bans/{id}"} {
			mux.Handle(path, httpkitmiddleware.Chain(endpoint.ManagedBans(config.Operations, config.Logger), guard))
		}
		for _, path := range []string{"GET /activity", "GET /bans/{id}/activity"} {
			mux.Handle(path, httpkitmiddleware.Chain(endpoint.Activity(config.Operations, config.Logger), guard))
		}
		if config.Workers != nil && config.Maintenance != nil {
			mux.Handle("GET /system", httpkitmiddleware.Chain(endpoint.System(config.Operations, config.Workers, config.Maintenance, config.Logger), guard))
		}
		mux.Handle("GET /deliveries/health", httpkitmiddleware.Chain(
			endpoint.DeliveryHealth(config.Operations, config.Logger),
			guard,
		))
		mux.Handle("GET /bans/{id}/timeline", httpkitmiddleware.Chain(
			endpoint.DecisionTimeline(config.Operations, config.Logger),
			guard,
		))
		mux.Handle("GET /incidents", httpkitmiddleware.Chain(
			endpoint.Incidents(config.Operations, config.Logger),
			guard,
		))
	}

	if config.Maintenance != nil {
		mux.Handle("GET /maintenance", httpkitmiddleware.Chain(
			endpoint.MaintenanceStatus(config.Maintenance),
			guard,
		))
		mux.Handle("POST /maintenance/prune", httpkitmiddleware.Chain(
			endpoint.RunMaintenance(config.Maintenance, config.Logger, maintenance.OperationPrune),
			guard,
		))
		mux.Handle("POST /maintenance/optimize", httpkitmiddleware.Chain(
			endpoint.RunMaintenance(config.Maintenance, config.Logger, maintenance.OperationOptimize),
			guard,
		))
	}

	if config.Workers != nil {
		mux.Handle("GET /workers", httpkitmiddleware.Chain(
			endpoint.Workers(config.Workers, config.Logger),
			guard,
		))
	}
}
