package retrydelivery

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gi8lino/keycloak-warden/pkg/client"
	"github.com/gi8lino/keycloak-warden/pkg/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRun(t *testing.T) {
	t.Parallel()

	request := model.RetryRequest{
		DecisionID:  "018f1234-5678-7000-8000-000000000001",
		Revision:    7,
		Destination: "edge",
		Actor:       "operator",
	}

	t.Run("sends the revision guard and acknowledges queue admission", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodPost, r.Method)
			assert.Equal(t, "/warden/deliveries/retry", r.URL.Path)
			assert.Equal(t, "Bearer secret", r.Header.Get("Authorization"))
			var received model.RetryRequest
			if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&received)) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			assert.Equal(t, request, received)
			assert.NoError(t, json.NewEncoder(w).Encode(model.RetryResponse{Queued: true}))
		}))
		t.Cleanup(server.Close)

		var result any
		err := Run(t.Context(), server.URL+"/warden", "secret", request, func(value any) error {
			result = value
			return nil
		})

		require.NoError(t, err)
		assert.Equal(t, map[string]bool{"queued": true}, result)
	})

	t.Run("does not acknowledge a rejected retry", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusConflict)
			assert.NoError(t, json.NewEncoder(w).Encode(map[string]string{"error": "revision changed"}))
		}))
		t.Cleanup(server.Close)

		called := false
		err := Run(t.Context(), server.URL, "secret", request, func(any) error {
			called = true
			return nil
		})

		var upstream *client.Error
		require.ErrorAs(t, err, &upstream)
		assert.Equal(t, http.StatusConflict, upstream.Code)
		assert.Equal(t, "revision changed", upstream.Message)
		assert.False(t, called)
	})

	t.Run("propagates output failure after queue admission", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			assert.NoError(t, json.NewEncoder(w).Encode(model.RetryResponse{Queued: true}))
		}))
		t.Cleanup(server.Close)

		failure := errors.New("output unavailable")
		require.ErrorIs(t, Run(t.Context(), server.URL, "secret", request, func(any) error { return failure }), failure)
	})

	t.Run("invalid client configuration does not write output", func(t *testing.T) {
		t.Parallel()

		called := false
		err := Run(t.Context(), "ftp://localhost", "secret", request, func(any) error {
			called = true
			return nil
		})

		require.Error(t, err)
		assert.False(t, called)
	})
}
