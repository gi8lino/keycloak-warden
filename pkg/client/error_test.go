package client_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gi8lino/keycloak-warden/pkg/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTypedHTTPError(t *testing.T) {
	t.Parallel()

	t.Run("preserves status without revealing bearer token", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"decision not found"}`))
		}))
		defer server.Close()

		api, err := client.New(server.URL, "private-secret")
		require.NoError(t, err)

		_, err = api.GetBan(t.Context(), "018f1234-5678-7000-8000-000000000099")

		require.Error(t, err)

		var problem *client.Error
		require.True(t, errors.As(err, &problem))
		assert.Equal(t, http.StatusNotFound, problem.Code)
		assert.Contains(t, problem.Error(), "decision not found")
		assert.NotContains(t, problem.Error(), "private-secret")
	})
}
