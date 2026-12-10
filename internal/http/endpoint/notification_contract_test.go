package endpoint

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/notifications"
	"github.com/gi8lino/keycloak-warden/internal/application/overview"
	"github.com/gi8lino/keycloak-warden/pkg/model"
	"github.com/stretchr/testify/assert"
)

// notificationContractService captures attempts and retries and returns an application outcome.
type notificationContractService struct {
	// NotificationQueries supplies unused notification listing operations.
	NotificationQueries
	// id is the delivery selected by the endpoint.
	id string
	// before is the exclusive attempt cursor.
	before int64
	// actor is the operator requesting a retry.
	actor string
	// err is the configured application outcome.
	err error
}

// Attempts records the selected delivery and cursor.
func (s *notificationContractService) Attempts(_ context.Context, id string, before int64) (model.NotificationAttemptPage, error) {
	s.id, s.before = id, before
	return model.NotificationAttemptPage{}, s.err
}

// Retry records the retry operator and delivery.
func (s *notificationContractService) Retry(_ context.Context, id, actor string, _ time.Time) error {
	s.id, s.actor = id, actor
	return s.err
}

func TestNotificationHTTPContract(t *testing.T) {
	t.Parallel()
	const id = "018f1234-5678-7000-8000-000000000001"
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("attempts forward exclusive cursor", func(t *testing.T) {
		t.Parallel()
		service := &notificationContractService{}
		request := httptest.NewRequest(http.MethodGet, "/notifications/"+id+"/attempts?before-number=7", nil)
		request.SetPathValue("id", id)
		response := httptest.NewRecorder()
		NotificationAttempts(service, logger)(response, request)

		assert.Equal(t, http.StatusOK, response.Code)
		assert.Equal(t, id, service.id)
		assert.Equal(t, int64(7), service.before)
	})
	t.Run("attempts reject duplicate cursors without querying", func(t *testing.T) {
		t.Parallel()
		service := &notificationContractService{}
		request := httptest.NewRequest(http.MethodGet, "/notifications/"+id+"/attempts?before-number=7&before-number=8", nil)
		request.SetPathValue("id", id)
		response := httptest.NewRecorder()
		NotificationAttempts(service, logger)(response, request)

		assert.Equal(t, http.StatusBadRequest, response.Code)
		assert.Empty(t, service.id)
	})
	t.Run("missing notification returns not found", func(t *testing.T) {
		t.Parallel()
		service := &notificationContractService{err: notifications.ErrNotFound}
		request := httptest.NewRequest(http.MethodGet, "/notifications/"+id+"/attempts", nil)
		request.SetPathValue("id", id)
		response := httptest.NewRecorder()
		NotificationAttempts(service, logger)(response, request)

		assert.Equal(t, http.StatusNotFound, response.Code)
		assert.Equal(t, id, service.id)
	})
	t.Run("retry conflict remains a conflict", func(t *testing.T) {
		t.Parallel()
		service := &notificationContractService{err: notifications.ErrRetryConflict}
		request := httptest.NewRequest(http.MethodPost, "/notifications/"+id+"/retry", strings.NewReader(`{"actor":"operator"}`))
		request.Header.Set("Content-Type", "application/json")
		request.SetPathValue("id", id)
		response := httptest.NewRecorder()
		RetryNotification(service, logger)(response, request)

		assert.Equal(t, http.StatusConflict, response.Code)
		assert.Equal(t, id, service.id)
		assert.Equal(t, "operator", service.actor)
	})
	t.Run("invalid retry is a bad request", func(t *testing.T) {
		t.Parallel()
		service := &notificationContractService{err: notifications.ErrRetryInvalid}
		request := httptest.NewRequest(http.MethodPost, "/notifications/"+id+"/retry", strings.NewReader(`{"actor":""}`))
		request.Header.Set("Content-Type", "application/json")
		request.SetPathValue("id", id)
		response := httptest.NewRecorder()
		RetryNotification(service, logger)(response, request)

		assert.Equal(t, http.StatusBadRequest, response.Code)
		assert.Equal(t, id, service.id)
	})
	t.Run("retry storage failures do not disclose diagnostics", func(t *testing.T) {
		t.Parallel()
		service := &notificationContractService{err: errors.New("private database path")}
		request := httptest.NewRequest(http.MethodPost, "/notifications/"+id+"/retry", strings.NewReader(`{"actor":"operator"}`))
		request.Header.Set("Content-Type", "application/json")
		request.SetPathValue("id", id)
		response := httptest.NewRecorder()
		RetryNotification(service, logger)(response, request)

		assert.Equal(t, http.StatusServiceUnavailable, response.Code)
		assert.Contains(t, response.Body.String(), "Notification retry unavailable.")
		assert.NotContains(t, response.Body.String(), "private database path")
	})
}

// failingOperationalQueries supplies an error for operational read requests.
type failingOperationalQueries struct {
	// OperationalQueries supplies unused incident operations.
	OperationalQueries
	// err is the service failure returned to the endpoint.
	err error
}

// Health returns the configured query failure.
func (s failingOperationalQueries) Health(context.Context) ([]model.DestinationHealth, error) {
	return nil, s.err
}

// Timeline returns the configured query failure.
func (s failingOperationalQueries) Timeline(context.Context, string, int) (model.TimelinePage, error) {
	return model.TimelinePage{}, s.err
}

func TestOperationalHTTPFailures(t *testing.T) {
	t.Parallel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Run("delivery health hides storage errors", func(t *testing.T) {
		t.Parallel()
		response := httptest.NewRecorder()
		service := failingOperationalQueries{err: errors.New("private database path")}
		DeliveryHealth(service, logger)(response, httptest.NewRequest(http.MethodGet, "/deliveries/health", nil))

		assert.Equal(t, http.StatusServiceUnavailable, response.Code)
		assert.Contains(t, response.Body.String(), "Administrative overview unavailable.")
		assert.NotContains(t, response.Body.String(), "private database path")
	})
	t.Run("missing decision timeline returns not found", func(t *testing.T) {
		t.Parallel()
		request := httptest.NewRequest(http.MethodGet, "/bans/018f1234-5678-7000-8000-000000000001/timeline", nil)
		request.SetPathValue("id", "018f1234-5678-7000-8000-000000000001")
		response := httptest.NewRecorder()
		DecisionTimeline(failingOperationalQueries{err: overview.ErrTimelineNotFound}, logger)(response, request)

		assert.Equal(t, http.StatusNotFound, response.Code)
	})
}
