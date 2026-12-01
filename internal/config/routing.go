package config

import (
	"fmt"
	"slices"

	"github.com/gi8lino/keycloak-warden/internal/destinations"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// Manual defines the default routing for operator actions.
type Manual struct {
	// Destinations selects default ban targets (never release targets).
	Destinations []string `yaml:"destinations"`
	// Notify selects default recipients of both manual actions.
	Notify []string `yaml:"notify"`
}

// validateRouting checks named references and rejects ambiguous provider roles.
func (cfg Config) validateRouting(catalog *destinations.Catalog) error {
	if err := catalog.ValidateReferences("manual.destinations", cfg.Manual.Destinations, destinations.Enforcement); err != nil {
		return err
	}

	if err := catalog.ValidateReferences("manual.notify", cfg.Manual.Notify, destinations.Notification); err != nil {
		return err
	}

	for _, rule := range cfg.Rules.Ordered() {
		if rule.Actions.Ban.Duration > 0 && len(rule.Actions.Ban.Destinations) == 0 {
			return fmt.Errorf("rule %q: ban requires at least one destination", rule.Name)
		}

		if err := catalog.ValidateReferences("rule "+rule.Name+" ban.destinations", rule.Actions.Ban.Destinations, destinations.Enforcement); err != nil {
			return err
		}

		if err := catalog.ValidateReferences("rule "+rule.Name+" notify", rule.Actions.Notify, destinations.Notification); err != nil {
			return err
		}
	}

	return nil
}

// ManualCatalog returns safe discovery metadata and a snapshot of operator defaults.
func (cfg Config) ManualCatalog(catalog *destinations.Catalog, observeOnly bool) model.DestinationCatalog {
	return model.DestinationCatalog{
		Items: catalog.Items(),
		Defaults: model.ManualRouting{
			Destinations: slices.Clone(cfg.Manual.Destinations),
			Notify:       slices.Clone(cfg.Manual.Notify),
		},
		ObserveOnly: observeOnly,
	}
}
