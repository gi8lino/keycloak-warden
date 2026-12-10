package endpoint_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gi8lino/keycloak-warden/internal/http/endpoint"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// overviewStub captures validated selectors passed to the application.
type overviewStub struct {
	// page captures the requested page number.
	page int
	// ip captures the requested address filter.
	ip string
	// state captures the requested decision state.
	state model.DecisionState
	// status captures the requested delivery status.
	status model.DeliveryStatus
	// destination captures the destination filter.
	destination string
	// through captures the history sequence boundary.
	through int64
}

// RevisionsThrough captures the requested history filters and sequence boundary.
func (s *overviewStub) RevisionsThrough(_ context.Context, page int, ip string, state model.DecisionState, through int64) (model.RevisionPage, error) {
	s.page, s.ip, s.state, s.through = page, ip, state, through

	return model.RevisionPage{
		Items: []model.Revision{},
		Page:  page,
	}, nil
}

// Deliveries captures the requested delivery filters.
func (s *overviewStub) Deliveries(_ context.Context, page int, status model.DeliveryStatus, destination string) (model.DeliveryOverviewPage, error) {
	s.page, s.status, s.destination = page, status, destination

	return model.DeliveryOverviewPage{
		Items: []model.DeliveryOverview{},
		Page:  page,
	}, nil
}

func TestOverviewEndpoints(t *testing.T) {
	t.Parallel()

	t.Run("returns filtered decision revisions", func(t *testing.T) {
		t.Parallel()

		service := &overviewStub{}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		response := httptest.NewRecorder()
		endpoint.DecisionHistory(service, logger)(response, httptest.NewRequest(http.MethodGet, "/decisions/history?page=2&ip=203.0.113.42&state=unbanned", nil))

		assert.Equal(t, http.StatusOK, response.Code)
		assert.Equal(t, 2, service.page)
		assert.Equal(t, "203.0.113.42", service.ip)
		assert.Equal(t, model.DecisionUnbanned, service.state)
		require.Contains(t, response.Body.String(), `"page":2`)
	})

	t.Run("passes a validated history sequence to the query service", func(t *testing.T) {
		t.Parallel()

		service := &overviewStub{}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		response := httptest.NewRecorder()
		endpoint.DecisionHistory(service, logger)(response, httptest.NewRequest(http.MethodGet, "/decisions/history?page=2&through-sequence=77", nil))

		assert.Equal(t, http.StatusOK, response.Code)
		assert.Equal(t, int64(77), service.through)
	})

	t.Run("rejects invalid history sequences", func(t *testing.T) {
		t.Parallel()

		service := &overviewStub{}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		response := httptest.NewRecorder()
		endpoint.DecisionHistory(service, logger)(response, httptest.NewRequest(http.MethodGet, "/decisions/history?through-sequence=-1", nil))

		assert.Equal(t, http.StatusBadRequest, response.Code)
		assert.Zero(t, service.page)
	})

	t.Run("returns filtered deliveries", func(t *testing.T) {
		t.Parallel()

		service := &overviewStub{}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		response := httptest.NewRecorder()
		endpoint.DeliveryOverview(service, logger)(response, httptest.NewRequest(http.MethodGet, "/deliveries?status=exhausted&destination=edge", nil))

		assert.Equal(t, http.StatusOK, response.Code)
		assert.Equal(t, model.DeliveryExhausted, service.status)
		assert.Equal(t, "edge", service.destination)
	})

	t.Run("rejects duplicate query parameters", func(t *testing.T) {
		t.Parallel()

		service := &overviewStub{}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		response := httptest.NewRecorder()
		endpoint.DecisionHistory(service, logger)(response, httptest.NewRequest(http.MethodGet, "/decisions/history?page=1&page=2", nil))

		assert.Equal(t, http.StatusBadRequest, response.Code)
		assert.Zero(t, service.page)
	})

	t.Run("rejects unknown selectors", func(t *testing.T) {
		t.Parallel()

		service := &overviewStub{}
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		response := httptest.NewRecorder()
		endpoint.DeliveryOverview(service, logger)(response, httptest.NewRequest(http.MethodGet, "/deliveries?unexpected=true", nil))

		assert.Equal(t, http.StatusBadRequest, response.Code)
		assert.Zero(t, service.page)
	})
}
