// Package config defines Warden's detection and destination configuration.
package config

import (
	"fmt"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/application/detection"
)

// Config contains detection and action destination configuration from YAML.
type Config struct {
	// ProtectedIPs lists addresses and CIDRs exempt from bans.
	ProtectedIPs []string `yaml:"protected-ips"`
	// Rules contains the resolved, enabled detection rules.
	Rules detection.Rules `yaml:"rules"`
	// Delivery contains shared retry settings.
	Delivery Delivery `yaml:"delivery"`
	// Destinations contains the typed named provider definitions.
	Destinations Destinations `yaml:"destinations"`
	// Manual contains defaults for operator actions.
	Manual Manual `yaml:"manual"`
}

// Validate checks the detection rules, protected addresses and structural target configuration.
func (cfg Config) Validate() error {
	if err := cfg.Rules.Validate(); err != nil {
		return fmt.Errorf("detection rules: %w", err)
	}

	if _, err := bans.NewProtection(cfg.ProtectedIPs); err != nil {
		return err
	}

	if err := cfg.Delivery.Validate(); err != nil {
		return err
	}

	catalog, err := cfg.Destinations.Catalog()
	if err != nil {
		return err
	}

	return cfg.validateRouting(catalog)
}

// ObservationWindow returns the longest configured counting window.
func (cfg Config) ObservationWindow() time.Duration {
	var window time.Duration

	for _, rule := range cfg.Rules {
		window = max(window, rule.Aggregation.Window)
	}

	return window
}
