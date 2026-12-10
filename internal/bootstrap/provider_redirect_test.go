package bootstrap

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProviderRedirectPolicy(t *testing.T) {
	t.Parallel()

	t.Run("does not forward authenticated requests to redirect target", func(t *testing.T) {
		t.Parallel()

		var calls atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(target.Close)

		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "Bearer test-token", r.Header.Get("Authorization"))
			w.Header().Set("Location", target.URL)
			w.WriteHeader(http.StatusTemporaryRedirect)
		}))
		t.Cleanup(origin.Close)

		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin.URL, http.NoBody)
		require.NoError(t, err)
		request.Header.Set("Authorization", "Bearer test-token")

		response, err := providerDependencies("test").Client.Do(request)
		require.NoError(t, err)
		defer response.Body.Close() // nolint:errcheck

		assert.Equal(t, http.StatusTemporaryRedirect, response.StatusCode)
		assert.Equal(t, target.URL, response.Header.Get("Location"))
		assert.Zero(t, calls.Load())
	})
}
