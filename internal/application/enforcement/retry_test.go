package enforcement

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gi8lino/keycloak-warden/pkg/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// retryRecorder records retry admission at the persistence boundary.
type retryRecorder struct {
	// calls counts accepted requests.
	calls int
	// request contains the normalized request.
	request model.RetryRequest
	// at is the requested retry time.
	at time.Time
	// err is the persistence outcome.
	err error
}

// RetryDelivery captures the admitted retry request.
func (s *retryRecorder) RetryDelivery(_ context.Context, request model.RetryRequest, at time.Time) error {
	s.calls++
	s.request, s.at = request, at
	return s.err
}

func TestRetryAdmission(t *testing.T) {
	t.Parallel()

	t.Run("rejects a missing store", func(t *testing.T) {
		t.Parallel()
		_, err := NewRetryService(nil, nil)
		require.Error(t, err)
	})

	t.Run("rejects invalid revisions before persistence", func(t *testing.T) {
		t.Parallel()
		store := &retryRecorder{}
		service, err := NewRetryService(store, []string{"edge"})
		require.NoError(t, err)
		require.ErrorIs(t, service.Retry(t.Context(), model.RetryRequest{
			Destination: "edge",
			Actor:       "operator",
		}, time.Now()), ErrRetryInvalid)
		assert.Zero(t, store.calls)
	})

	t.Run("rejects unsafe operator identities", func(t *testing.T) {
		t.Parallel()
		store := &retryRecorder{}
		service, err := NewRetryService(store, []string{"edge"})
		require.NoError(t, err)
		request := model.RetryRequest{
			Revision:    1,
			Destination: "edge",
			Actor:       "operator\nother",
		}
		require.ErrorIs(t, service.Retry(t.Context(), request, time.Now()), ErrRetryInvalid)
		request.Actor = strings.Repeat("a", 513)
		require.ErrorIs(t, service.Retry(t.Context(), request, time.Now()), ErrRetryInvalid)
		request.Actor = "  "
		require.ErrorIs(t, service.Retry(t.Context(), request, time.Now()), ErrRetryInvalid)
		assert.Zero(t, store.calls)
	})

	t.Run("rejects removed destinations", func(t *testing.T) {
		t.Parallel()
		store := &retryRecorder{}
		service, err := NewRetryService(store, []string{"edge"})
		require.NoError(t, err)
		require.ErrorIs(t, service.Retry(t.Context(), model.RetryRequest{
			Revision:    1,
			Destination: "removed",
			Actor:       "operator",
		}, time.Now()), ErrRetryConflict)
		assert.Zero(t, store.calls)
	})

	t.Run("preserves revision and time and propagates storage conflicts", func(t *testing.T) {
		t.Parallel()
		store := &retryRecorder{err: ErrRetryConflict}
		names := []string{"edge"}
		service, err := NewRetryService(store, names)
		require.NoError(t, err)
		names[0] = "replacement"
		now := time.Now()
		request := model.RetryRequest{
			DecisionID:  "decision",
			Revision:    7,
			Destination: "edge",
			Actor:       " operator ",
		}
		require.ErrorIs(t, service.Retry(t.Context(), request, now), ErrRetryConflict)
		request.Actor = "operator"
		assert.Equal(t, request, store.request)
		assert.Equal(t, now, store.at)
		assert.Equal(t, 1, store.calls)
		store.err = nil
		require.NoError(t, service.Retry(t.Context(), request, now))
		assert.Equal(t, 2, store.calls)
	})
}
