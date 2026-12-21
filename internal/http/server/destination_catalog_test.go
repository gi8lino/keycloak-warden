package server_test

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/containeroo/tinyflags"
	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/http/server"
	"github.com/gi8lino/keycloak-warden/internal/sqlite"
	"github.com/gi8lino/keycloak-warden/pkg/client"
	"github.com/gi8lino/keycloak-warden/pkg/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDestinationCatalogContract(t *testing.T) {
	t.Parallel()

	t.Run("catalog snapshots cannot mutate live routing", func(t *testing.T) {
		t.Parallel()

		store, err := sqlite.Open(t.Context(), filepath.Join(t.TempDir(), "warden.db"))
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, store.Close()) })

		catalog := model.DestinationCatalog{
			Items: []model.Destination{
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
			},
			Defaults: model.ManualRouting{
				Destinations: []string{"edge"},
				Notify:       []string{"ops"},
			},
		}
		service, err := bans.NewAdminService(store, catalog, bans.Policy{})
		require.NoError(t, err)
		expected := service.Destinations()
		require.Len(t, expected.Items, 2)
		require.Len(t, expected.Defaults.Destinations, 1)
		require.Len(t, expected.Defaults.Notify, 1)

		catalog.Items[0].Name = "changed-input"
		catalog.Defaults.Destinations[0] = "changed-input"
		catalog.Defaults.Notify[0] = "changed-input"

		snapshot := service.Destinations()
		require.Equal(t, expected, snapshot)
		snapshot.Items[0].Name = "changed-output"
		snapshot.Defaults.Destinations[0] = "changed-output"
		snapshot.Defaults.Notify[0] = "changed-output"
		assert.Equal(t, expected, service.Destinations())

		handlers := newTestServer(server.Config{
			Logger:     slog.Default(),
			Secret:     tinyflags.NewSecret("snitch-secret"),
			AdminToken: tinyflags.NewSecret("admin-token"),
			Readiness:  store,
			Processor:  noopProcessor{},
			BanAdmin:   service,
		})
		upstream := httptest.NewServer(handlers.Application)
		t.Cleanup(upstream.Close)

		api, err := client.New(upstream.URL, "admin-token")
		require.NoError(t, err)
		actual, err := api.Destinations(t.Context())
		require.NoError(t, err)
		assert.Equal(t, expected, actual)
	})

	t.Run("catalog requires administrator authentication", func(t *testing.T) {
		t.Parallel()

		application, _ := liveBanHandlers(t)
		response := adminRequest(application, http.MethodGet, "/destinations", "", "")

		assert.Equal(t, http.StatusUnauthorized, response.Code)
		assert.NotContains(t, response.Body.String(), `"defaults"`)
	})
}
