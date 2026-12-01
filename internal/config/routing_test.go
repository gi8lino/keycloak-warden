package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRouting validates explicit routing and disjoint destination roles.
func TestRouting(t *testing.T) {
	t.Parallel()

	t.Run("manual policy selects separate roles", func(t *testing.T) {
		t.Parallel()

		cfg := Config{
			Manual: Manual{
				Destinations: []string{"edge"},
				Notify:       []string{"ops"},
			},
			Destinations: Destinations{
				Cloudflare: map[string]CloudflareTarget{"edge": {}},
				Webhook:    map[string]WebhookTarget{"ops": {}},
			},
		}
		require.NoError(t, cfg.validateRouting())
		assert.Equal(t, []string{"edge"}, cfg.EnforcementNames())
		assert.Equal(t, []string{"ops"}, cfg.NotificationNames())
	})

	t.Run("rejects a webhook in both roles", func(t *testing.T) {
		t.Parallel()

		cfg := Config{
			Manual:       Manual{Destinations: []string{"ops"}, Notify: []string{"ops"}},
			Destinations: Destinations{Webhook: map[string]WebhookTarget{"ops": {}}},
		}
		require.ErrorContains(t, cfg.validateRouting(), "cannot enforce")
	})

	t.Run("rejects cloudflare notifications", func(t *testing.T) {
		t.Parallel()

		cfg := Config{
			Manual:       Manual{Notify: []string{"edge"}},
			Destinations: Destinations{Cloudflare: map[string]CloudflareTarget{"edge": {}}},
		}
		require.ErrorContains(t, cfg.validateRouting(), "expected notification webhook")
	})

	t.Run("rejects duplicate routes", func(t *testing.T) {
		t.Parallel()

		cfg := Config{
			Manual:       Manual{Destinations: []string{"edge", "edge"}},
			Destinations: Destinations{Cloudflare: map[string]CloudflareTarget{"edge": {}}},
		}
		require.ErrorContains(t, cfg.validateRouting(), "duplicate destination")
	})
}
