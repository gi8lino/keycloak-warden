package endpoint

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/application/detection"
	"github.com/gi8lino/keycloak-warden/internal/application/enforcement"
	httpresponse "github.com/gi8lino/keycloak-warden/internal/http/response"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// RetryOperations exposes validated explicit retries.
type RetryOperations interface {
	Retry(context.Context, model.RetryRequest, time.Time) error
}

// RetryDelivery queues one exhausted current delivery via the application service.
func RetryDelivery(service RetryOperations, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request model.RetryRequest
		if !decodeAdminPayload(w, r, &request, "Invalid retry request.", "Retry request is too large.") {
			return
		}

		if !model.ValidID(request.DecisionID) {
			httpresponse.Problem(w, http.StatusBadRequest, "Invalid decision ID.")
			return
		}

		err := service.Retry(r.Context(), request, time.Now())
		switch {
		case errors.Is(err, enforcement.ErrRetryNotFound):
			httpresponse.Problem(w, http.StatusNotFound, "Decision not found.")
		case errors.Is(err, enforcement.ErrRetryInvalid):
			httpresponse.Problem(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, enforcement.ErrRetryConflict):
			httpresponse.Problem(w, http.StatusConflict, err.Error())
		case err != nil:
			logger.Error(
				"delivery retry failed",
				"error", err,
			)
			httpresponse.Problem(w, http.StatusServiceUnavailable, "Retry unavailable.")
		default:
			logger.Info(
				"delivery retry queued",
				"event", "delivery_retry_queued",
				"decision_id", request.DecisionID,
				"revision", request.Revision,
				"destination", request.Destination,
				"actor", request.Actor,
			)
			httpresponse.Respond(w, http.StatusAccepted, model.RetryResponse{Queued: true})
		}
	}
}

// OperationalQueries exposes read-only operational projections.
type OperationalQueries interface {
	ManagedBans(context.Context, model.BanFilter, string) (model.BanPage, error)
	Activity(context.Context, string, int) (model.ActivityPage, error)
	Health(context.Context) ([]model.DestinationHealth, error)
	Timeline(context.Context, string, int) (model.TimelinePage, error)
	Incidents(context.Context, detection.IncidentQuery) (model.IncidentPage, error)
}

// DeliveryHealth returns current counts grouped by destination.
func DeliveryHealth(service OperationalQueries, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		result, err := service.Health(r.Context())
		if writeOverviewError(w, logger, err) {
			return
		}

		httpresponse.Respond(w, http.StatusOK, result)
	}
}

// DecisionTimeline returns persisted chronological decision activity.
func DecisionTimeline(service OperationalQueries, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, page, ok := overviewQuery(w, r)
		if !ok {
			return
		}

		if !model.ValidID(r.PathValue("id")) {
			httpresponse.Problem(w, http.StatusBadRequest, "Invalid decision ID.")
			return
		}

		result, err := service.Timeline(r.Context(), r.PathValue("id"), page)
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

// Incidents returns recorded named rule threshold hits.
func Incidents(service OperationalQueries, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		query, err := parseIncidentQuery(r.URL.RawQuery)
		if err != nil {
			httpresponse.Problem(w, http.StatusBadRequest, "Invalid incident query.")
			return
		}

		result, err := service.Incidents(r.Context(), query)
		if writeOverviewError(w, logger, err) {
			return
		}

		httpresponse.Respond(w, http.StatusOK, result)
	}
}

// parseIncidentQuery rejects ambiguous transport input before application validation.
func parseIncidentQuery(raw string) (detection.IncidentQuery, error) {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return detection.IncidentQuery{}, err
	}

	query := detection.IncidentQuery{}
	for key, entries := range values {
		if len(entries) != 1 {
			return detection.IncidentQuery{}, errors.New("duplicate incident selector")
		}

		switch key {
		case "before-id":
			query.BeforeID = entries[0]
			if !model.ValidID(query.BeforeID) {
				return detection.IncidentQuery{}, errors.New("invalid incident cursor")
			}
		case "rule":
			query.Rule = entries[0]
		case "kind":
			query.Kind = entries[0]
		default:
			return detection.IncidentQuery{}, errors.New("unsupported incident selector")
		}
	}

	return query, nil
}
