package bootstrap

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gi8lino/keycloak-warden/internal/config"
	"github.com/gi8lino/keycloak-warden/internal/destinations"
	"github.com/gi8lino/keycloak-warden/internal/providers/cloudflare"
	"github.com/gi8lino/keycloak-warden/internal/providers/webhook"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

func TestBuildDestinations(t *testing.T) {
	t.Parallel()

	t.Run("constructs mixed roles with independent attempt limits", func(t *testing.T) {
		t.Parallel()

		limit := 2
		cfg := config.Destinations{
			Cloudflare: map[string]cloudflare.Config{
				"edge": {
					ZoneID:   strings.Repeat("a", 32),
					APIToken: "token",
				},
			},
			Webhook: map[string]webhook.Config{
				"firewall": {
					Role: "enforcement",
					URL:  "https://example.org/firewall",
				},
				"ops": {
					URL:         "https://example.org/notifications",
					MaxAttempts: &limit,
				},
			},
		}
		catalog, err := cfg.Catalog()
		require.NoError(t, err)

		global := 4
		targets, err := BuildDestinations(catalog, config.Delivery{MaxAttempts: &global}, false)
		require.NoError(t, err)

		assert.Len(t, targets.Enforcement, 2)
		assert.Len(t, targets.Notifications, 1)
		assert.IsType(t, cloudflare.Provider{}, targets.Enforcement["edge"].Provider)
		assert.IsType(t, webhook.Provider[model.Decision]{}, targets.Enforcement["firewall"].Provider)
		assert.IsType(t, webhook.Provider[model.Notification]{}, targets.Notifications["ops"].Provider)
		assert.Equal(t, 4, targets.Enforcement["edge"].MaxAttempts)
		assert.Equal(t, 4, targets.Enforcement["firewall"].MaxAttempts)
		assert.Equal(t, 2, targets.Notifications["ops"].MaxAttempts)
		assert.Equal(t, "9c53f3aba035217710089c7bc5a9b139149e8da46815c96c5142c319c13ce6e0", targets.Enforcement["edge"].Identity)
		assert.Equal(t, "9ebfc134e395f60c0dd68964ce341dc1363791dada174b33343165f3a36eb971", targets.Notifications["ops"].Identity)
	})

	t.Run("skips only enforcement resolution in observe-only mode", func(t *testing.T) {
		t.Parallel()

		cfg := config.Destinations{
			Cloudflare: map[string]cloudflare.Config{
				"edge": {
					ZoneID:   "file:" + t.TempDir() + "/missing-zone",
					APIToken: "file:" + t.TempDir() + "/missing-token",
				},
			},
			Webhook: map[string]webhook.Config{
				"firewall": {
					Role: "enforcement",
					URL:  "file:" + t.TempDir() + "/missing-url",
				},
				"ops": {URL: "https://example.org/notifications"},
			},
		}
		catalog, err := cfg.Catalog()
		require.NoError(t, err)

		targets, err := BuildDestinations(catalog, config.Delivery{}, true)
		require.NoError(t, err)

		assert.Empty(t, targets.Enforcement)
		assert.Contains(t, targets.Notifications, "ops")
		assert.Equal(t, []string{"edge", "firewall"}, catalog.NamesFor(destinations.Enforcement))

		_, err = BuildDestinations(catalog, config.Delivery{}, false)
		require.ErrorContains(t, err, "zone-id")
	})

	t.Run("rejects unresolved notification credentials in observe-only mode", func(t *testing.T) {
		t.Parallel()

		cfg := config.Destinations{
			Webhook: map[string]webhook.Config{
				"ops": {URL: "file:" + t.TempDir() + "/missing-url"},
			},
		}
		catalog, err := cfg.Catalog()
		require.NoError(t, err)

		_, err = BuildDestinations(catalog, config.Delivery{}, true)
		require.ErrorContains(t, err, `target "webhook.ops": url:`)
	})

	t.Run("rejects duplicate exclusive Cloudflare zones after normalization", func(t *testing.T) {
		t.Parallel()

		cfg := config.Destinations{
			Cloudflare: map[string]cloudflare.Config{
				"primary": {
					ZoneID:   strings.Repeat("a", 32),
					APIToken: "first-token",
				},
				"secondary": {
					ZoneID:   strings.Repeat("A", 32),
					APIToken: "second-token",
				},
			},
		}
		catalog, err := cfg.Catalog()
		require.NoError(t, err)

		_, err = BuildDestinations(catalog, config.Delivery{}, false)
		require.ErrorContains(t, err, `destinations "primary" and "secondary" reference the same exclusive cloudflare resource`)
	})

	t.Run("permits shared notification endpoints", func(t *testing.T) {
		t.Parallel()

		cfg := config.Destinations{
			Webhook: map[string]webhook.Config{
				"first":  {URL: "https://example.org/hook"},
				"second": {URL: "https://example.org/hook"},
			},
		}
		catalog, err := cfg.Catalog()
		require.NoError(t, err)

		targets, err := BuildDestinations(catalog, config.Delivery{}, false)
		require.NoError(t, err)

		assert.Len(t, targets.Notifications, 2)
		assert.Equal(t, targets.Notifications["first"].Identity, targets.Notifications["second"].Identity)
	})
}
