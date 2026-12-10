package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gi8lino/keycloak-warden/internal/destinations"
	"github.com/gi8lino/keycloak-warden/internal/providers/cloudflare"
	"github.com/gi8lino/keycloak-warden/internal/providers/webhook"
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
				Cloudflare: map[string]cloudflare.Config{"edge": {ZoneID: "zone", APIToken: "token"}},
				Webhook:    map[string]webhook.Config{"ops": {URL: "https://example.org"}},
			},
		}
		catalog, err := cfg.Destinations.Catalog()
		require.NoError(t, err)
		require.NoError(t, cfg.validateRouting(catalog))
		assert.Equal(t, []string{"edge"}, catalog.NamesFor(destinations.Enforcement))
		assert.Equal(t, []string{"ops"}, catalog.NamesFor(destinations.Notification))
	})

	t.Run("rejects a webhook in both roles", func(t *testing.T) {
		t.Parallel()

		cfg := Config{
			Manual: Manual{
				Destinations: []string{"ops"},
				Notify:       []string{"ops"},
			},
			Destinations: Destinations{Webhook: map[string]webhook.Config{"ops": {URL: "https://example.org"}}},
		}
		catalog, err := cfg.Destinations.Catalog()
		require.NoError(t, err)
		require.ErrorContains(t, cfg.validateRouting(catalog), `requires role "enforcement"`)
	})

	t.Run("rejects cloudflare notifications", func(t *testing.T) {
		t.Parallel()

		cfg := Config{
			Manual:       Manual{Notify: []string{"edge"}},
			Destinations: Destinations{Cloudflare: map[string]cloudflare.Config{"edge": {ZoneID: "zone", APIToken: "token"}}},
		}
		catalog, err := cfg.Destinations.Catalog()
		require.NoError(t, err)
		require.ErrorContains(t, cfg.validateRouting(catalog), `requires role "notification"`)
	})

	t.Run("rejects duplicate routes", func(t *testing.T) {
		t.Parallel()

		cfg := Config{
			Manual:       Manual{Destinations: []string{"edge", "edge"}},
			Destinations: Destinations{Cloudflare: map[string]cloudflare.Config{"edge": {ZoneID: "zone", APIToken: "token"}}},
		}
		catalog, err := cfg.Destinations.Catalog()
		require.NoError(t, err)
		require.ErrorContains(t, cfg.validateRouting(catalog), "duplicate destination")
	})
}
