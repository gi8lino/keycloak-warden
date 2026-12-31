package endpoint

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/detection"
	"github.com/gi8lino/keycloak-warden/internal/application/enforcement"
	"github.com/gi8lino/keycloak-warden/pkg/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// retryOperation records the parsed request and returns a configurable service outcome.
type retryOperation struct {
	// request captures the request forwarded to the application.
	request model.RetryRequest
	// err is the application outcome.
	err error
}

// Retry records the request without touching a destination.
func (s *retryOperation) Retry(_ context.Context, request model.RetryRequest, _ time.Time) error {
	s.request = request

	return s.err
}

func TestRetryEndpoint(t *testing.T) {
	t.Parallel()

	t.Run("accepted means queued not delivered", func(t *testing.T) {
		t.Parallel()

		service := &retryOperation{}
		request := httptest.NewRequest(http.MethodPost, "/deliveries/retry", strings.NewReader(`{"decisionId":"018f1234-5678-7000-8000-000000000001","revision":4,"destination":"edge","actor":"operator"}`))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		RetryDelivery(service, slog.New(slog.NewTextHandler(io.Discard, nil)))(response, request)

		assert.Equal(t, http.StatusAccepted, response.Code)
		assert.JSONEq(t, `{"queued":true}`, response.Body.String())
		assert.Equal(t, model.RetryRequest{
			DecisionID:  "018f1234-5678-7000-8000-000000000001",
			Revision:    4,
			Destination: "edge",
			Actor:       "operator",
		}, service.request)
	})

	t.Run("stale revision is a conflict", func(t *testing.T) {
		t.Parallel()

		service := &retryOperation{err: enforcement.ErrRetryConflict}
		request := httptest.NewRequest(http.MethodPost, "/deliveries/retry", strings.NewReader(`{"decisionId":"018f1234-5678-7000-8000-000000000001","revision":4,"destination":"edge","actor":"operator"}`))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		RetryDelivery(service, slog.New(slog.NewTextHandler(io.Discard, nil)))(response, request)

		assert.Equal(t, http.StatusConflict, response.Code)
	})

	t.Run("missing decision is not found", func(t *testing.T) {
		t.Parallel()

		service := &retryOperation{err: enforcement.ErrRetryNotFound}
		request := httptest.NewRequest(http.MethodPost, "/deliveries/retry", strings.NewReader(`{"decisionId":"018f1234-5678-7000-8000-000000000001","revision":4,"destination":"edge","actor":"operator"}`))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		RetryDelivery(service, slog.New(slog.NewTextHandler(io.Discard, nil)))(response, request)

		assert.Equal(t, http.StatusNotFound, response.Code)
	})

	t.Run("rejects unknown JSON fields", func(t *testing.T) {
		t.Parallel()

		service := &retryOperation{}
		request := httptest.NewRequest(http.MethodPost, "/deliveries/retry", strings.NewReader(`{"unknown":true}`))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		RetryDelivery(service, slog.New(slog.NewTextHandler(io.Discard, nil)))(response, request)

		require.Equal(t, http.StatusBadRequest, response.Code)
		assert.Empty(t, service.request)
	})
}

func TestParseIncidentQuery(t *testing.T) {
	t.Parallel()

	t.Run("preserves selectors", func(t *testing.T) {
		t.Parallel()

		query, err := parseIncidentQuery("before-id=018f1234-5678-7000-8000-000000000042&rule=admin-audit&kind=admin")
		require.NoError(t, err)
		assert.Equal(t, detection.IncidentQuery{
			BeforeID: "018f1234-5678-7000-8000-000000000042",
			Rule:     "admin-audit",
			Kind:     "admin",
		}, query)
	})

	t.Run("allows the newest unfiltered page", func(t *testing.T) {
		t.Parallel()

		query, err := parseIncidentQuery("")
		require.NoError(t, err)
		assert.Empty(t, query)
	})

	t.Run("rejects malformed escaping", func(t *testing.T) {
		t.Parallel()

		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/incidents?rule=%ZZ", nil)
		// A nil service ensures rejected input cannot reach the application layer.
		Incidents(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))(response, request)

		assert.Equal(t, http.StatusBadRequest, response.Code)
	})

	t.Run("rejects semicolon syntax", func(t *testing.T) {
		t.Parallel()

		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/incidents?rule=a;b", nil)
		// A nil service ensures rejected input cannot reach the application layer.
		Incidents(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))(response, request)

		assert.Equal(t, http.StatusBadRequest, response.Code)
	})

	t.Run("rejects duplicate rules", func(t *testing.T) {
		t.Parallel()

		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/incidents?rule=a&rule=b", nil)
		// A nil service ensures rejected input cannot reach the application layer.
		Incidents(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))(response, request)

		assert.Equal(t, http.StatusBadRequest, response.Code)
	})

	t.Run("rejects duplicate cursors", func(t *testing.T) {
		t.Parallel()

		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/incidents?before-id=1&before-id=2", nil)
		// A nil service ensures rejected input cannot reach the application layer.
		Incidents(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))(response, request)

		assert.Equal(t, http.StatusBadRequest, response.Code)
	})

	t.Run("rejects unknown selectors", func(t *testing.T) {
		t.Parallel()

		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/incidents?page=2", nil)
		// A nil service ensures rejected input cannot reach the application layer.
		Incidents(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))(response, request)

		assert.Equal(t, http.StatusBadRequest, response.Code)
	})

	t.Run("rejects empty cursors", func(t *testing.T) {
		t.Parallel()

		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/incidents?before-id=", nil)
		// A nil service ensures rejected input cannot reach the application layer.
		Incidents(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))(response, request)

		assert.Equal(t, http.StatusBadRequest, response.Code)
	})

	t.Run("rejects zero cursors", func(t *testing.T) {
		t.Parallel()

		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/incidents?before-id=0", nil)
		// A nil service ensures rejected input cannot reach the application layer.
		Incidents(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))(response, request)

		assert.Equal(t, http.StatusBadRequest, response.Code)
	})

	t.Run("rejects overflowing cursors", func(t *testing.T) {
		t.Parallel()

		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/incidents?before-id=9223372036854775808", nil)
		// A nil service ensures rejected input cannot reach the application layer.
		Incidents(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))(response, request)

		assert.Equal(t, http.StatusBadRequest, response.Code)
	})
}

func TestInvalidUUIDBoundary(t *testing.T) {
	t.Parallel()
	t.Run("timeline rejects UUIDv4", func(t *testing.T) {
		t.Parallel()
		request := httptest.NewRequest(http.MethodGet, "/bans/018f1234-5678-4000-8000-000000000001/timeline", nil)
		request.SetPathValue("id", "018f1234-5678-4000-8000-000000000001")
		response := httptest.NewRecorder()
		DecisionTimeline(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))(response, request)
		assert.Equal(t, http.StatusBadRequest, response.Code)
	})
	t.Run("retry rejects malformed ID", func(t *testing.T) {
		t.Parallel()
		request := httptest.NewRequest(http.MethodPost, "/deliveries/retry", strings.NewReader(`{"decisionId":"one","revision":4,"destination":"edge","actor":"operator"}`))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		RetryDelivery(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))(response, request)
		assert.Equal(t, http.StatusBadRequest, response.Code)
	})
	t.Run("notification attempts reject numeric ID", func(t *testing.T) {
		t.Parallel()
		request := httptest.NewRequest(http.MethodGet, "/notifications/42/attempts", nil)
		request.SetPathValue("id", "42")
		response := httptest.NewRecorder()
		NotificationAttempts(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))(response, request)
		assert.Equal(t, http.StatusBadRequest, response.Code)
	})
	t.Run("notification history rejects numeric cursor", func(t *testing.T) {
		t.Parallel()
		request := httptest.NewRequest(http.MethodGet, "/notifications?before-id=42", nil)
		response := httptest.NewRecorder()
		NotificationHistory(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))(response, request)
		assert.Equal(t, http.StatusBadRequest, response.Code)
	})
}
