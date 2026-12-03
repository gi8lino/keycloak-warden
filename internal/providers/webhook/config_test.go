package webhook

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gi8lino/keycloak-warden/internal/destinations"
)

func TestAllowedWebhook(t *testing.T) {
	t.Parallel()

	t.Run("accepts HTTPS with path and query", func(t *testing.T) {
		t.Parallel()

		assertAllowedWebhook(t, "https://receiver.example.com/events?key=123", true)
	})

	t.Run("accepts local HTTP", func(t *testing.T) {
		t.Parallel()

		assertAllowedWebhook(t, "http://localhost:8080/events", true)
	})

	t.Run("accepts IPv6 loopback HTTP", func(t *testing.T) {
		t.Parallel()

		assertAllowedWebhook(t, "http://[::1]:8080/events", true)
	})

	t.Run("rejects remote HTTP", func(t *testing.T) {
		t.Parallel()

		assertAllowedWebhook(t, "http://receiver.example.com/events", false)
	})

	t.Run("rejects embedded credentials", func(t *testing.T) {
		t.Parallel()

		assertAllowedWebhook(t, "https://user:secret@receiver.example.com/events", false)
	})

	t.Run("rejects fragments", func(t *testing.T) {
		t.Parallel()

		assertAllowedWebhook(t, "https://receiver.example.com/events#fragment", false)
	})

	t.Run("rejects missing host", func(t *testing.T) {
		t.Parallel()

		assertAllowedWebhook(t, "https:///events", false)
	})

	t.Run("rejects nil URL", func(t *testing.T) {
		t.Parallel()

		assert.False(t, allowedWebhook(nil))
	})
}

// assertAllowedWebhook parses a URL and checks its transport policy decision.
func assertAllowedWebhook(t *testing.T, rawURL string, want bool) {
	t.Helper()

	u, err := url.Parse(rawURL)
	require.NoError(t, err)
	assert.Equal(t, want, allowedWebhook(u))
}

func TestSendResolved(t *testing.T) {
	t.Parallel()

	t.Run("defaults to disabled", func(t *testing.T) {
		t.Parallel()

		cfg := Config{URL: "https://example.com/hook"}
		require.NoError(t, cfg.Validate())
		assert.False(t, cfg.Metadata().SendResolved)
	})

	t.Run("allows notification destinations to opt in", func(t *testing.T) {
		t.Parallel()

		cfg := Config{
			URL:          "https://example.com/hook",
			SendResolved: true,
		}
		require.NoError(t, cfg.Validate())
		assert.True(t, cfg.Metadata().SendResolved)
	})

	t.Run("rejects opt in on enforcement destinations", func(t *testing.T) {
		t.Parallel()

		cfg := Config{
			URL:          "https://example.com/hook",
			Role:         "enforcement",
			SendResolved: true,
		}
		require.ErrorContains(t, cfg.Validate(), "send-resolved requires notification role")
	})
}

func TestConfigRole(t *testing.T) {
	t.Parallel()

	t.Run("omitted role defaults to notification", func(t *testing.T) {
		t.Parallel()

		cfg := Config{URL: "https://example.com/hook"}

		require.NoError(t, cfg.Validate())
		assert.Equal(t, destinations.Notification, cfg.Metadata().Role)
	})

	t.Run("accepts explicit notification role", func(t *testing.T) {
		t.Parallel()

		cfg := Config{
			Role: destinations.Notification,
			URL:  "https://example.com/hook",
		}

		require.NoError(t, cfg.Validate())
		assert.Equal(t, destinations.Notification, cfg.Metadata().Role)
	})

	t.Run("accepts explicit enforcement role", func(t *testing.T) {
		t.Parallel()

		cfg := Config{
			Role: destinations.Enforcement,
			URL:  "https://example.com/hook",
		}

		require.NoError(t, cfg.Validate())
		assert.Equal(t, destinations.Enforcement, cfg.Metadata().Role)
	})

	t.Run("rejects unsupported role", func(t *testing.T) {
		t.Parallel()

		cfg := Config{
			Role: "unknown",
			URL:  "https://example.com/hook",
		}

		require.ErrorContains(t, cfg.Validate(), "role must be notification or enforcement")
	})
}
