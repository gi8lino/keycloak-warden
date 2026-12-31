package server_test

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/containeroo/tinyflags"
	"github.com/gi8lino/keycloak-warden/internal/config"
	"github.com/gi8lino/keycloak-warden/internal/http/server"
	"github.com/gi8lino/keycloak-warden/pkg/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// configurationAdmin exposes the public catalog built from the test configuration.
type configurationAdmin struct {
	noOpBanAdministration
	// catalog contains the manual routing defaults.
	catalog model.DestinationCatalog
}

// Destinations returns the same sanitized metadata as the manual ban form.
func (a configurationAdmin) Destinations() model.DestinationCatalog {
	return a.catalog
}

func TestConfiguration(t *testing.T) {
	t.Parallel()

	const input = `rules:
  builtin.brute-force:
    enabled: true
    actions:
      ban:
        duration: 30m
        destinations: [edge]
      notify: [security]
destinations:
  cloudflare:
    edge:
      zone-id: env:PRIVATE_ZONE
      api-token: env:PRIVATE_TOKEN
  webhook:
    security:
      url: https://private.example.org/hook
manual:
  destinations: [edge]
  notify: [security]
`
	path := filepath.Join(t.TempDir(), "warden.yaml")
	require.NoError(t, os.WriteFile(path, []byte(input), 0600))

	cfg, err := config.Load(path)
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())

	catalog, err := cfg.Destinations.Catalog()
	require.NoError(t, err)

	defaults := cfg.ManualCatalog(catalog, true)
	app := newTestServer(server.Config{
		Logger:     slog.Default(),
		Secret:     tinyflags.NewSecret("snitch-secret"),
		AdminToken: tinyflags.NewSecret("admin-token"),
		Processor:  noopProcessor{},
		BanAdmin:   configurationAdmin{catalog: defaults},
		Rules:      cfg.Rules.Ordered(),
	}).Application

	denied := adminRequest(app, http.MethodGet, "/configuration", "", "")
	require.Equal(t, http.StatusUnauthorized, denied.Code)

	response := adminRequest(app, http.MethodGet, "/configuration", "admin-token", "")
	require.Equal(t, http.StatusOK, response.Code)
	assert.Equal(t, "no-store", response.Header().Get("Cache-Control"))

	for _, private := range []string{"PRIVATE_ZONE", "PRIVATE_TOKEN", "private.example.org", "snitch-secret", "admin-token"} {
		assert.NotContains(t, response.Body.String(), private)
	}

	var result model.Configuration
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &result))
	assert.Equal(t, defaults, result.Destinations)
	require.Len(t, result.Rules, 1)

	rule := result.Rules[0]
	assert.Equal(t, "builtin.brute-force", rule.Name)
	assert.Equal(t, []string{"LOGIN_ERROR"}, rule.Events)
	assert.Equal(t, 5, rule.Threshold)
	assert.Equal(t, "1m0s", rule.Window)
	assert.Equal(t, "30m0s", rule.BanDuration)
	assert.Equal(t, []string{"edge"}, rule.Destinations)
	assert.Equal(t, []string{"security"}, rule.Notify)
}
