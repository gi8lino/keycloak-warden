package destinations_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gi8lino/keycloak-warden/internal/destinations"
	"github.com/gi8lino/keycloak-warden/internal/providers/cloudflare"
	"github.com/gi8lino/keycloak-warden/internal/providers/webhook"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

func TestCatalog(t *testing.T) {
	t.Parallel()

	t.Run("indexes definitions and exposes only safe ordered metadata", func(t *testing.T) {
		t.Parallel()

		catalog := destinations.NewCatalog()
		require.NoError(t, catalog.Register("ops", webhook.Config{URL: "env:PRIVATE_ENDPOINT"}))
		require.NoError(t, catalog.Register("edge", cloudflare.Config{
			ZoneID:   "env:PRIVATE_ZONE",
			APIToken: "env:PRIVATE_TOKEN",
		}))

		assert.Equal(t, []string{"edge", "ops"}, catalog.Names())
		assert.Equal(t, []string{"edge"}, catalog.NamesFor(destinations.Enforcement))
		assert.Equal(t, []string{"ops"}, catalog.NamesFor(destinations.Notification))
		assert.Equal(t, []model.Destination{
			{
				Name:     "edge",
				Provider: "cloudflare",
				Role:     "enforcement",
			},
			{
				Name:     "ops",
				Provider: "webhook",
				Role:     "notification",
			},
		}, catalog.Items())

		definition, ok := catalog.Lookup("edge")
		require.True(t, ok)
		assert.IsType(t, cloudflare.Config{}, definition)
		_, ok = catalog.Lookup("missing")
		assert.False(t, ok)
	})

	t.Run("rejects invalid roles without resolving credentials", func(t *testing.T) {
		t.Parallel()

		catalog := destinations.NewCatalog()
		err := catalog.Register("ops", webhook.Config{
			URL:  "env:PRIVATE_ENDPOINT",
			Role: "both",
		})

		require.ErrorContains(t, err, "role must be notification or enforcement")
		assert.Empty(t, catalog.Names())
	})

	t.Run("rejects invalid per-destination attempt limit", func(t *testing.T) {
		t.Parallel()

		catalog := destinations.NewCatalog()
		limit := 0
		err := catalog.Register("ops", webhook.Config{
			URL:         "https://example.org/hook",
			MaxAttempts: &limit,
		})

		require.ErrorContains(t, err, "max-attempts")
		assert.Empty(t, catalog.Names())
	})

	t.Run("validates references against the required role", func(t *testing.T) {
		t.Parallel()

		catalog := destinations.NewCatalog()
		require.NoError(t, catalog.Register("ops", webhook.Config{URL: "https://example.org/hook"}))

		require.NoError(t, catalog.ValidateReferences("notify", []string{"ops"}, destinations.Notification))
		require.ErrorContains(t, catalog.ValidateReferences("ban", []string{"ops"}, destinations.Enforcement), `requires role "enforcement"`)
		require.ErrorContains(t, catalog.ValidateReferences("notify", []string{"missing"}, destinations.Notification), "unknown destination")
		require.ErrorContains(t, catalog.ValidateReferences("notify", []string{"ops", "ops"}, destinations.Notification), "duplicate destination")
	})
}
