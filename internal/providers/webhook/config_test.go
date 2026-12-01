package webhook

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
