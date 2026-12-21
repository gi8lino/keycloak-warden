package server

import (
	"net/http"

	httpkitmiddleware "github.com/containeroo/httpkit/middleware"

	"github.com/gi8lino/keycloak-warden/internal/http/endpoint"
	"github.com/gi8lino/keycloak-warden/internal/http/middleware"
)

// newApplication registers ingestion and authenticated administrative routes.
func newApplication(config Config) http.Handler {
	mux := http.NewServeMux()

	middlewares := []httpkitmiddleware.Middleware{
		middleware.RequestContext(),
	}

	mux.Handle("POST /events", httpkitmiddleware.Chain(
		endpoint.Events(config.Processor, config.Logger, config.Metrics),
		middleware.AuthenticateSnitch(config.Secret.Reveal()),
	))

	registerAdminRoutes(mux, config)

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
