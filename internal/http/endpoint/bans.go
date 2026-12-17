package endpoint

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	httpresponse "github.com/gi8lino/keycloak-warden/internal/http/response"
	"github.com/gi8lino/keycloak-warden/internal/ipaddress"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// BanAdministration manages administrative ban operations.
type BanAdministration interface {
	BanManual(context.Context, bans.ManualBanRequest, time.Time) (model.Record, error)
	Release(context.Context, string, model.ManualRouting, time.Time) (model.Record, error)
	Destinations() model.DestinationCatalog
	// ListActivePage reads one bounded active-ban page.
	ListActivePage(context.Context, time.Time, string) (model.ActiveBanPage, error)
	GetDecisionPage(context.Context, string, time.Time, int, int64) (model.Record, error)
}

// CreateBan creates or extends a manual ban, returning its effective decision.
func CreateBan(service BanAdministration, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		payload, ok := decodeBanPayload(w, r)
		if !ok {
			return
		}

		duration, err := time.ParseDuration(payload.Duration)
		if err != nil {
			httpresponse.Problem(w, http.StatusBadRequest, "Invalid ban duration.")
			return
		}

		ip, err := ipaddress.ParseUnicast(strings.TrimSpace(payload.IP))
		if err != nil {
			httpresponse.Problem(w, http.StatusBadRequest, "Invalid IP address: expected a single unicast address.")
			return
		}

		record, err := service.BanManual(r.Context(), bans.ManualBanRequest{
			ManualRouting: payload.ManualRouting,
			IP:            ip,
			Duration:      duration,
			Reason:        payload.Reason,
		}, time.Now())
		if writeBanError(w, logger, err) {
			return
		}

		logger.Info(
			"manual ban requested",
			"event", "manual_ban_requested",
			"decision_id", record.Decision.ID,
			"ip", record.Decision.IP,
			"expires_at", record.Decision.ExpiresAt,
		)

		httpresponse.Respond(w, http.StatusOK, record)
	}
}

// decodeBanPayload decodes the manual ban request.
func decodeBanPayload(w http.ResponseWriter, r *http.Request) (model.CreateBanRequest, bool) {
	var payload model.CreateBanRequest
	ok := decodeAdminPayload(w, r, &payload, "Invalid ban request.", "Ban request is too large.")

	return payload, ok
}

// ListBans returns current blocks and their independent sources.
func ListBans(service BanAdministration, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || !validActiveQuery(query) {
			httpresponse.Problem(w, http.StatusBadRequest, "Invalid active-ban cursor.")
			return
		}

		list, err := service.ListActivePage(r.Context(), time.Now(), query.Get("after-ip"))
		if writeBanError(w, logger, err) {
			return
		}

		httpresponse.Respond(w, http.StatusOK, list)
	}
}

// GetBan returns one persisted decision together with its sources and deliveries.
func GetBan(service BanAdministration, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page, throughRevision, err := parseBanHistoryQuery(r.URL.RawQuery)
		if err != nil {
			httpresponse.Problem(w, http.StatusBadRequest, err.Error())
			return
		}

		if !model.ValidID(r.PathValue("id")) {
			httpresponse.Problem(w, http.StatusBadRequest, "Invalid decision ID.")
			return
		}

		record, err := service.GetDecisionPage(r.Context(), r.PathValue("id"), time.Now(), page, throughRevision)
		if writeBanError(w, logger, err) {
			return
		}

		httpresponse.Respond(w, http.StatusOK, record)
	}
}

// ReleaseBan clears selected active ban sources and resets their detection counts.
func ReleaseBan(service BanAdministration, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !model.ValidID(r.PathValue("id")) {
			httpresponse.Problem(w, http.StatusBadRequest, "Invalid decision ID.")
			return
		}

		var routing *model.ManualRouting
		if !decodeAdminPayload(w, r, &routing, "Invalid release request.", "Release request is too large.") {
			return
		}
		if routing == nil {
			httpresponse.Problem(w, http.StatusBadRequest, "Expected a release object.")
			return
		}
		record, err := service.Release(r.Context(), r.PathValue("id"), *routing, time.Now())
		if writeBanError(w, logger, err) {
			return
		}

		logger.Info(
			"ban sources removed",
			"event", "ban_sources_removed",
			"decision_id", record.Decision.ID,
			"ip", record.Decision.IP,
			"state", record.Decision.State,
		)
		httpresponse.Respond(w, http.StatusOK, record)
	}
}

// writeBanError maps application errors to safe HTTP responses and logs infrastructure errors.
func writeBanError(w http.ResponseWriter, logger *slog.Logger, err error) bool {
	if err == nil {
		return false
	}

	switch {
	case errors.Is(err, bans.ErrProtected), errors.Is(err, bans.ErrObserveOnly), errors.Is(err, bans.ErrNoDestinations):
		httpresponse.Problem(w, http.StatusConflict, err.Error())
	case errors.Is(err, bans.ErrInvalid):
		httpresponse.Problem(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, bans.ErrNotFound):
		httpresponse.Problem(w, http.StatusNotFound, "Manual ban or decision not found.")
	default:
		logger.Error(
			"manual ban operation failed",
			"event", "manual_ban_operation_failed",
			"error", err,
		)
		httpresponse.Problem(w, http.StatusServiceUnavailable, "Administrative operation unavailable.")
	}

	return true
}

// Destinations returns the sanitized manual-action configuration.
func Destinations(service BanAdministration) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		httpresponse.Respond(w, http.StatusOK, service.Destinations())
	}
}

// validActiveQuery permits only one exclusive IP cursor.
func validActiveQuery(query url.Values) bool {
	for name, values := range query {
		if name != "after-ip" || len(values) != 1 || values[0] == "" {
			return false
		}
	}
	return true
}

// parseBanHistoryQuery parses the optional history page and revision fence.
func parseBanHistoryQuery(raw string) (int, int64, error) {
	query, err := url.ParseQuery(raw)
	if err != nil {
		return 0, 0, errors.New("Invalid history query.") // nolint:staticcheck
	}

	page, err := parseBanHistoryPage(query)
	if err != nil {
		return 0, 0, err
	}

	through, err := parseBanHistoryRevision(query)
	if err != nil {
		return 0, 0, err
	}

	for key := range query {
		if key != "history-page" && key != "history-through-revision" {
			return 0, 0, errors.New("Invalid history query.") // nolint:staticcheck
		}
	}

	return page, through, nil
}

// parseBanHistoryPage defaults to the first page; the application validates its bounds.
func parseBanHistoryPage(query url.Values) (int, error) {
	values, ok := query["history-page"]
	if !ok {
		return 1, nil
	}
	if len(values) != 1 {
		return 0, errors.New("Invalid history page.") // nolint:staticcheck
	}

	page, err := strconv.Atoi(values[0])
	if err != nil {
		return 0, errors.New("Invalid history page.") // nolint:staticcheck
	}

	return page, nil
}

// parseBanHistoryRevision accepts an omitted fence or one positive revision.
func parseBanHistoryRevision(query url.Values) (int64, error) {
	values, ok := query["history-through-revision"]
	if !ok {
		return 0, nil
	}
	if len(values) != 1 {
		return 0, errors.New("Invalid history revision.") // nolint:staticcheck
	}

	through, err := strconv.ParseInt(values[0], 10, 64)
	if err != nil || through < 1 {
		return 0, errors.New("Invalid history revision.") // nolint:staticcheck
	}

	return through, nil
}
