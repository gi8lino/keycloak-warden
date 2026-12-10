package notifications

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// notificationRetryFunc implements the retry persistence boundary for admission tests.
type notificationRetryFunc func(context.Context, string, string, map[string]string, time.Time) error

// RetryNotification forwards the admitted retry to the test callback.
func (f notificationRetryFunc) RetryNotification(ctx context.Context, id, actor string, identities map[string]string, at time.Time) error {
	return f(ctx, id, actor, identities, at)
}

func TestNotificationRetryAdmission(t *testing.T) {
	t.Parallel()

	t.Run("rejects invalid actors without accessing storage", func(t *testing.T) {
		t.Parallel()
		service := NewRetryService(nil, nil)
		require.ErrorIs(t, service.Retry(t.Context(), "delivery", " ", time.Now()), ErrRetryInvalid)
		require.ErrorIs(t, service.Retry(t.Context(), "delivery", "a\tb", time.Now()), ErrRetryInvalid)
		require.ErrorIs(t, service.Retry(t.Context(), "delivery", strings.Repeat("a", 513), time.Now()), ErrRetryInvalid)
	})

	t.Run("snapshots routing identities and normalizes the operator", func(t *testing.T) {
		t.Parallel()
		now := time.Now()
		calls := 0
		store := notificationRetryFunc(func(_ context.Context, id, actor string, identities map[string]string, at time.Time) error {
			calls++
			assert.Equal(t, "delivery", id)
			assert.Equal(t, "operator", actor)
			assert.Equal(t, map[string]string{"slack": "original"}, identities)
			assert.Equal(t, now, at)
			return ErrRetryConflict
		})
		targets := map[string]Target{"slack": {Identity: "original"}}
		service := NewRetryService(store, targets)
		targets["slack"] = Target{Identity: "replacement"}
		targets["new"] = Target{Identity: "new"}

		require.ErrorIs(t, service.Retry(t.Context(), "delivery", " operator ", now), ErrRetryConflict)
		assert.Equal(t, 1, calls)
	})
}
