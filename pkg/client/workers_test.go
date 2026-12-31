package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gi8lino/keycloak-warden/pkg/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestWorkerStatus verifies the public admin client's worker endpoint contract.
func TestWorkerStatus(t *testing.T) {
	t.Parallel()

	t.Run("decodes workers and respects route prefix", func(t *testing.T) {
		t.Parallel()

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/warden/system", r.URL.Path)
			assert.Equal(t, http.MethodGet, r.Method)
			assert.Equal(t, "Bearer token", r.Header.Get("Authorization"))

			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"workers":{"enforcement":{"state":"idle","startedAt":"2026-11-25T08:00:00Z","pendingDeliveries":3},"maintenance":{"state":"processing","startedAt":"2026-11-25T08:00:00Z"}}}`))
		}))
		defer upstream.Close()

		api, err := New(upstream.URL+"/warden", "token")
		require.NoError(t, err)

		snapshot, err := api.SystemStatus(context.Background())

		require.NoError(t, err)
		assert.Equal(t, model.WorkerIdle, snapshot.Workers.Enforcement.State)
		assert.Equal(t, 3, snapshot.Workers.Enforcement.PendingDeliveries)
		assert.Equal(t, model.WorkerProcessing, snapshot.Workers.Maintenance.State)
	})

	t.Run("propagates HTTP error without a fabricated status", func(t *testing.T) {
		t.Parallel()

		upstream := httptest.NewServer(http.NotFoundHandler())
		defer upstream.Close()

		api, err := New(upstream.URL, "token")
		require.NoError(t, err)

		snapshot, err := api.SystemStatus(t.Context())

		require.Error(t, err)
		assert.Empty(t, snapshot.Workers.Enforcement.State)
	})
}
