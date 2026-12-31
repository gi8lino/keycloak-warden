package endpoint

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	httpresponse "github.com/gi8lino/keycloak-warden/internal/http/response"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// ManagedBans returns the directory or one decision with its Keycloak context.
func ManagedBans(service OperationalQueries, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if id != "" {
			if r.URL.RawQuery != "" {
				httpresponse.Problem(w, http.StatusBadRequest, "Unexpected decision filters.")
				return
			}

			details, err := service.Details(r.Context(), id)
			if errors.Is(err, bans.ErrNotFound) {
				httpresponse.Problem(w, http.StatusNotFound, "Decision not found.")
				return
			}

			if writeOverviewError(w, logger, err) {
				return
			}

			httpresponse.Respond(w, http.StatusOK, details)
			return
		}

		v, page, ok := overviewQuery(w, r, "state", "q", "destination", "source", "enforcement")
		if !ok {
			return
		}

		f := model.BanFilter{
			Page:        page,
			State:       v.Get("state"),
			Search:      v.Get("q"),
			Destination: v.Get("destination"),
			Source:      v.Get("source"),
			Enforcement: v.Get("enforcement"),
		}

		result, err := service.ManagedBans(r.Context(), f)
		if writeOverviewError(w, logger, err) {
			return
		}

		httpresponse.Respond(w, http.StatusOK, result)
	}
}

// Activity returns the same event shape for global and decision-scoped reads.
func Activity(service OperationalQueries, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, page, ok := overviewQuery(w, r)
		if !ok {
			return
		}

		id := r.PathValue("id")
		if id != "" && !model.ValidID(id) {
			httpresponse.Problem(w, http.StatusBadRequest, "Invalid decision ID.")
			return
		}

		result, err := service.Activity(r.Context(), r.PathValue("id"), page)
		if errors.Is(err, bans.ErrNotFound) {
			httpresponse.Problem(w, http.StatusNotFound, "Decision not found.")
			return
		}

		if writeOverviewError(w, logger, err) {
			return
		}

		httpresponse.Respond(w, http.StatusOK, result)
	}
}

// System aggregates operational status without changing worker schedules.
func System(service OperationalQueries, workers WorkerStatus, maintenance MaintenanceOperations, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		health, err := service.Health(r.Context())
		if writeOverviewError(w, logger, err) {
			return
		}

		status, err := workers.Snapshot(r.Context())
		if writeOverviewError(w, logger, err) {
			return
		}

		httpresponse.Respond(w, http.StatusOK, model.SystemStatus{
			Workers:      status,
			Maintenance:  maintenance.Snapshot(),
			Destinations: health,
		})
	}
}

// Review serves one record and a page of its related events.
func Review(service OperationalQueries, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, page, ok := overviewQuery(w, r)
		if !ok {
			return
		}

		result, err := service.Review(r.Context(), r.PathValue("id"), page)
		if errors.Is(err, bans.ErrNotFound) {
			httpresponse.Problem(w, http.StatusNotFound, "Record not found.")
			return
		}
		if writeOverviewError(w, logger, err) {
			return
		}
		httpresponse.Respond(w, http.StatusOK, result)
	}
}
