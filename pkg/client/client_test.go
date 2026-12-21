package client

import (
	"context"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNew(t *testing.T) {
	t.Parallel()

	t.Run("accepts loopback HTTP with a token", func(t *testing.T) {
		t.Parallel()

		client, err := New("http://127.0.0.1:8081", "secret")

		require.NoError(t, err)
		require.NotNil(t, client)
		assert.Equal(t, "[REDACTED]", client.token.String())
	})

	t.Run("rejects remote unencrypted HTTP", func(t *testing.T) {
		t.Parallel()

		_, err := New("http://example.com:8081", "admin")

		require.Error(t, err)
	})

	t.Run("accepts remote HTTP with explicit opt-in", func(t *testing.T) {
		t.Parallel()

		api, err := New(
			"http://keycloak-warden.keycloak.svc.cluster.local:8080/warden",
			"admin",
			WithAllowInsecureHTTP(),
		)

		require.NoError(t, err)
		assert.NotNil(t, api)
	})

	t.Run("accepts remote HTTPS with explicit opt-in", func(t *testing.T) {
		t.Parallel()

		api, err := New("https://warden.example.com", "admin", WithAllowInsecureHTTP())

		require.NoError(t, err)
		assert.NotNil(t, api)
	})

	t.Run("rejects unsupported scheme with explicit opt-in", func(t *testing.T) {
		t.Parallel()

		_, err := New("ftp://warden.example.com", "admin", WithAllowInsecureHTTP())

		require.ErrorContains(t, err, "HTTPS")
	})

	t.Run("rejects credentials with explicit opt-in", func(t *testing.T) {
		t.Parallel()

		_, err := New("http://user:pass@warden.example.com", "admin", WithAllowInsecureHTTP())

		require.ErrorContains(t, err, "application-url")
	})

	t.Run("ignores nil option", func(t *testing.T) {
		t.Parallel()

		_, err := New("http://warden:8080", "admin", nil)

		require.ErrorContains(t, err, "HTTPS")
	})

	t.Run("rejects URL credentials", func(t *testing.T) {
		t.Parallel()

		_, err := New("http://user:pass@localhost:8081", "admin")

		require.Error(t, err)
	})

	t.Run("rejects unsupported schemes", func(t *testing.T) {
		t.Parallel()

		_, err := New("ftp://localhost", "admin")

		require.Error(t, err)
	})

	t.Run("accepts application route prefix", func(t *testing.T) {
		t.Parallel()

		client, err := New("http://localhost:8081/warden", "admin")

		require.NoError(t, err)
		assert.NotNil(t, client)
	})

	t.Run("rejects query parameters", func(t *testing.T) {
		t.Parallel()

		_, err := New("https://localhost?debug=1", "admin")

		require.Error(t, err)
	})

	t.Run("requires admin token", func(t *testing.T) {
		t.Parallel()

		_, err := New("http://localhost:8081", "")

		require.ErrorContains(t, err, "admin-token")
	})
}

func TestValidateURL(t *testing.T) {
	t.Parallel()

	t.Run("accepts remote HTTPS", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, ValidateURL("https://warden.example.com:8443"))
	})

	t.Run("accepts local HTTP", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, ValidateURL("http://127.0.0.1:8081"))
	})

	t.Run("rejects remote HTTP", func(t *testing.T) {
		t.Parallel()

		require.ErrorContains(t, ValidateURL("http://warden:8081"), "HTTPS")
	})

	t.Run("accepts remote HTTP with explicit opt-in", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, ValidateURL(
			"http://keycloak-warden.keycloak.svc.cluster.local:8080/warden",
			WithAllowInsecureHTTP(),
		))
	})

	t.Run("rejects unsupported scheme with explicit opt-in", func(t *testing.T) {
		t.Parallel()

		require.ErrorContains(t, ValidateURL(
			"ftp://keycloak-warden:8080",
			WithAllowInsecureHTTP(),
		), "HTTPS")
	})

	t.Run("rejects malformed URL with explicit opt-in", func(t *testing.T) {
		t.Parallel()

		require.ErrorContains(t, ValidateURL(
			"http://warden:8080?token=secret",
			WithAllowInsecureHTTP(),
		), "application-url")
	})

	t.Run("rejects invalid route prefix with explicit opt-in", func(t *testing.T) {
		t.Parallel()

		require.ErrorContains(t, ValidateURL(
			"http://warden:8080/warden//bans",
			WithAllowInsecureHTTP(),
		), "route prefix")
	})

	t.Run("ignores nil option", func(t *testing.T) {
		t.Parallel()

		require.ErrorContains(t, ValidateURL("http://warden:8080", nil), "HTTPS")
	})

	t.Run("accepts prefixed application URL", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, ValidateURL("https://warden.example.com/warden"))
	})

	t.Run("rejects path traversal in route prefix", func(t *testing.T) {
		t.Parallel()

		require.ErrorContains(t, ValidateURL("https://warden.example.com/warden/../bans"), "route prefix")
	})

	t.Run("rejects encoded route prefix", func(t *testing.T) {
		t.Parallel()

		require.ErrorContains(t, ValidateURL("https://warden.example.com/ward%65n"), "application-url")
	})

	t.Run("rejects credentials", func(t *testing.T) {
		t.Parallel()

		require.ErrorContains(t, ValidateURL("https://user:password@warden.example.com"), "application-url")
	})

	t.Run("rejects trailing question mark", func(t *testing.T) {
		t.Parallel()

		require.ErrorContains(t, ValidateURL("https://warden.example.com?"), "application-url")
	})

	t.Run("rejects unsupported scheme", func(t *testing.T) {
		t.Parallel()

		require.ErrorContains(t, ValidateURL("ftp://warden.example.com"), "HTTPS")
	})

	t.Run("rejects missing host", func(t *testing.T) {
		t.Parallel()

		require.ErrorContains(t, ValidateURL("https:///"), "application-url")
	})
}

func TestInsecureHTTPOptionRequests(t *testing.T) {
	t.Parallel()

	t.Run("preserves bearer authentication and URL prefix", func(t *testing.T) {
		t.Parallel()

		authHeader := make(chan string, 1)
		requestPath := make(chan string, 1)

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader <- r.Header.Get("Authorization")
			requestPath <- r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{}"))
		}))
		t.Cleanup(server.Close)

		api, err := New(server.URL+"/warden", "secret", WithAllowInsecureHTTP())
		require.NoError(t, err)

		bans, err := api.List(t.Context())

		require.NoError(t, err)
		assert.Empty(t, bans)
		assert.Equal(t, "Bearer secret", <-authHeader)
		assert.Equal(t, "/warden/bans", <-requestPath)
	})

	t.Run("does not follow redirects", func(t *testing.T) {
		t.Parallel()

		redirected := make(chan struct{}, 1)
		destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			redirected <- struct{}{}
			_, _ = w.Write([]byte("{}"))
		}))
		t.Cleanup(destination.Close)

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", destination.URL+"/bans")
			w.WriteHeader(http.StatusTemporaryRedirect)
		}))
		t.Cleanup(server.Close)

		api, err := New(server.URL, "secret", WithAllowInsecureHTTP())
		require.NoError(t, err)

		_, err = api.List(t.Context())

		require.ErrorContains(t, err, "application HTTP 307")

		select {
		case <-redirected:
			t.Fatal("administrative client followed a redirect")
		default:
		}
	})
}

func TestValidateMaxResponseBytes(t *testing.T) {
	t.Parallel()

	t.Run("accepts the client default", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, ValidateMaxResponseBytes(DefaultMaxResponseBytes))
	})

	t.Run("accepts the minimum positive value", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, ValidateMaxResponseBytes(1))
	})

	t.Run("rejects zero", func(t *testing.T) {
		t.Parallel()

		require.ErrorContains(t, ValidateMaxResponseBytes(0), "must be positive")
	})

	t.Run("rejects negative values", func(t *testing.T) {
		t.Parallel()

		require.ErrorContains(t, ValidateMaxResponseBytes(-1), "must be positive")
	})

	t.Run("rejects a limit that overflows the sentinel", func(t *testing.T) {
		t.Parallel()

		if strconv.IntSize != 64 {
			t.Skip("MaxInt does not overflow int64 on 32-bit systems")
		}

		require.ErrorContains(t, ValidateMaxResponseBytes(math.MaxInt), "less than MaxInt64")
	})

	t.Run("accepts the largest sentinel-safe limit", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, ValidateMaxResponseBytes(math.MaxInt-1))
	})
}

func TestRequestOptions(t *testing.T) {
	t.Parallel()

	t.Run("ordinary timeout override reaches request", func(t *testing.T) {
		t.Parallel()

		c := deadlineClient(t, time.Second, 2*time.Second, WithRequestTimeout(2*time.Second))
		_, err := c.List(t.Context())
		require.NoError(t, err)
	})

	t.Run("maintenance timeout is independent", func(t *testing.T) {
		t.Parallel()

		c := deadlineClient(t, 3*time.Second, 4*time.Second, WithRequestTimeout(time.Second), WithMaintenanceTimeout(4*time.Second))
		_, err := c.PruneObservations(t.Context())
		require.NoError(t, err)
	})

	t.Run("caller deadline takes precedence", func(t *testing.T) {
		t.Parallel()

		c := deadlineClient(t, time.Second, 2*time.Second, WithRequestTimeout(time.Minute))
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()

		_, err := c.List(ctx)
		require.NoError(t, err)
	})

	t.Run("response at configured limit is accepted", func(t *testing.T) {
		t.Parallel()

		c := responseLimitClient(t, "{}")
		_, err := c.List(t.Context())
		require.NoError(t, err)
	})

	t.Run("response exceeding configured limit is rejected", func(t *testing.T) {
		t.Parallel()

		c := responseLimitClient(t, "{} ")
		_, err := c.List(t.Context())

		require.ErrorContains(t, err, "exceeds 2 bytes")
	})

	t.Run("zero request timeout is rejected", func(t *testing.T) {
		t.Parallel()

		assertRejectedOption(t, WithRequestTimeout(0))
	})

	t.Run("negative request timeout is rejected", func(t *testing.T) {
		t.Parallel()

		assertRejectedOption(t, WithRequestTimeout(-time.Second))
	})

	t.Run("zero maintenance timeout is rejected", func(t *testing.T) {
		t.Parallel()

		assertRejectedOption(t, WithMaintenanceTimeout(0))
	})

	t.Run("negative maintenance timeout is rejected", func(t *testing.T) {
		t.Parallel()

		assertRejectedOption(t, WithMaintenanceTimeout(-time.Second))
	})

	t.Run("zero response limit is rejected", func(t *testing.T) {
		t.Parallel()

		assertRejectedOption(t, WithMaxResponseBytes(0))
	})

	t.Run("negative response limit is rejected", func(t *testing.T) {
		t.Parallel()

		assertRejectedOption(t, WithMaxResponseBytes(-1))
	})

	t.Run("overflowing response limit is rejected on 64 bit platforms", func(t *testing.T) {
		t.Parallel()

		if int64(math.MaxInt) != math.MaxInt64 {
			t.Skip("int cannot represent MaxInt64")
		}

		assertRejectedOption(t, WithMaxResponseBytes(math.MaxInt))
	})

	t.Run("options are applied once with last override winning", func(t *testing.T) {
		t.Parallel()

		calls := 0
		c, err := New("http://localhost", "secret", nil, WithRequestTimeout(time.Second), func(o *clientOptions) {
			calls++
			o.clientTimeout = 2 * time.Second
		})
		require.NoError(t, err)
		assert.Equal(t, 1, calls)
		assert.Equal(t, 2*time.Second, c.options.clientTimeout)
	})
}

// assertRejectedOption verifies invalid settings fail before any client can send requests.
func assertRejectedOption(t *testing.T, option Option) {
	t.Helper()

	c, err := New("http://localhost", "secret", option)

	require.Error(t, err)
	assert.Nil(t, c)
}

// deadlineClient checks the deadline on requests produced by the configured client.
func deadlineClient(t *testing.T, minimum, maximum time.Duration, options ...Option) *Client {
	t.Helper()

	c, err := New("http://localhost", "secret", options...)
	require.NoError(t, err)

	c.http.Transport = maintenanceTransport(func(r *http.Request) (*http.Response, error) {
		deadline, ok := r.Context().Deadline()
		require.True(t, ok)

		remaining := time.Until(deadline)

		assert.Greater(t, remaining, minimum)
		assert.LessOrEqual(t, remaining, maximum)

		body := "{}"

		if r.URL.Path == "/bans" {
			body = "{}"
		}

		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     make(http.Header),
		}, nil
	})

	return c
}

// responseLimitClient provides a bounded response without depending on network timing.
func responseLimitClient(t *testing.T, body string) *Client {
	t.Helper()

	c, err := New("http://localhost", "secret", WithMaxResponseBytes(2))
	require.NoError(t, err)

	c.http.Transport = maintenanceTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     make(http.Header),
		}, nil
	})

	return c
}
