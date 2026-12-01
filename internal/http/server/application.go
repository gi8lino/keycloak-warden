package server

import (
	"net/http"

	httpkitmiddleware "github.com/containeroo/httpkit/middleware"

	"github.com/gi8lino/keycloak-warden/internal/http/endpoint"
	"github.com/gi8lino/keycloak-warden/internal/http/middleware"
	"github.com/gi8lino/keycloak-warden/internal/maintenance"
)

// newApplication registers ingestion and authenticated administrative routes.
func newApplication(config Config) http.Handler {
	mux := http.NewServeMux()

	middlewares := []httpkitmiddleware.Middleware{
		middleware.RequestContext(),
	}

	mux.Handle("POST /events", httpkitmiddleware.Chain(
		endpoint.Events(config.Processor, config.Logger, config.Metrics),
		middleware.AuthenticateSnitch(config.Secret),
	))

	// An absent administrator credential disables every administrative route.
	if config.AdminToken != "" && config.BanAdmin != nil {
		guard := middleware.AuthenticateAdmin(config.AdminToken)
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

	if config.AdminToken != "" && config.Retry != nil {
		mux.Handle("POST /deliveries/retry", httpkitmiddleware.Chain(
			endpoint.RetryDelivery(config.Retry, config.Logger),
			middleware.AuthenticateAdmin(config.AdminToken)),
		)
	}

	if config.AdminToken != "" && config.Operations != nil {
		guard := middleware.AuthenticateAdmin(config.AdminToken)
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

	if config.AdminToken != "" && config.Notifications != nil {
		guard := middleware.AuthenticateAdmin(config.AdminToken)
		mux.Handle("GET /notifications", httpkitmiddleware.Chain(
			endpoint.NotificationHistory(config.Notifications, config.Logger),
			guard))
		mux.Handle("GET /notifications/{id}/attempts", httpkitmiddleware.Chain(
			endpoint.NotificationAttempts(config.Notifications, config.Logger),
			guard,
		))
	}

	if config.AdminToken != "" && config.NotificationRetry != nil {
		mux.Handle("POST /notifications/{id}/retry", httpkitmiddleware.Chain(
			endpoint.RetryNotification(config.NotificationRetry, config.Logger),
			middleware.AuthenticateAdmin(config.AdminToken)),
		)
	}

	if config.AdminToken != "" && config.Overview != nil {
		guard := middleware.AuthenticateAdmin(config.AdminToken)
		mux.Handle("GET /decisions/history", httpkitmiddleware.Chain(
			endpoint.DecisionHistory(config.Overview, config.Logger),
			guard,
		))
		mux.Handle("GET /deliveries", httpkitmiddleware.Chain(
			endpoint.DeliveryOverview(config.Overview, config.Logger),
			guard,
		))
	}

	if config.AdminToken != "" && config.Maintenance != nil {
		guard := middleware.AuthenticateAdmin(config.AdminToken)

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

	if config.AdminToken != "" && config.Workers != nil {
		mux.Handle("GET /workers", httpkitmiddleware.Chain(
			endpoint.Workers(config.Workers, config.Logger),
			middleware.AuthenticateAdmin(config.AdminToken),
		))
	}

	if config.AccessLog {
		middlewares = append(middlewares, httpkitmiddleware.AccessLog(
			config.Logger,
			httpkitmiddleware.WithAccessLogFields(
				httpkitmiddleware.LogMethod,
				httpkitmiddleware.LogPath,
				httpkitmiddleware.LogStatus,
				httpkitmiddleware.LogDuration,
				httpkitmiddleware.LogErrorReference,
			),
		))
	}

	middlewares = append(middlewares, middleware.RecoverPanics(config.Logger))

	application := httpkitmiddleware.Chain(mux, middlewares...)

	if config.MetricsEnabled {
		application = config.Metrics.InstrumentHTTP(application)
	}

	return application
}
