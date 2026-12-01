package config

import (
	"maps"
	"slices"

	"github.com/gi8lino/keycloak-warden/internal/destinations"
	"github.com/gi8lino/keycloak-warden/internal/providers/cloudflare"
	"github.com/gi8lino/keycloak-warden/internal/providers/webhook"
)

// Destinations groups named destinations by provider for strict YAML decoding.
type Destinations struct {
	// Webhook maps names to outbound HTTP destinations.
	Webhook map[string]webhook.Config `yaml:"webhook"`
	// Cloudflare maps names to Cloudflare zones.
	Cloudflare map[string]cloudflare.Config `yaml:"cloudflare"`
}

// Catalog converts typed YAML definitions into a validated provider-independent catalog.
func (d Destinations) Catalog() (*destinations.Catalog, error) {
	catalog := destinations.NewCatalog()

	for _, name := range slices.Sorted(maps.Keys(d.Webhook)) {
		if err := catalog.Register(name, d.Webhook[name]); err != nil {
			return nil, err
		}
	}

	for _, name := range slices.Sorted(maps.Keys(d.Cloudflare)) {
		if err := catalog.Register(name, d.Cloudflare[name]); err != nil {
			return nil, err
		}
	}

	return catalog, nil
}
