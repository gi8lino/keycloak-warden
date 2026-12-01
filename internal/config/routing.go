package config

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// Manual defines the default routing for operator actions.
type Manual struct {
	// Destinations selects default ban targets (never release targets).
	Destinations []string `yaml:"destinations"`
	// Notify selects default recipients of both manual actions.
	Notify []string `yaml:"notify"`
}

// NotificationNames returns all configured notification destinations.
func (cfg Config) NotificationNames() []string {
	names := make([]string, 0, len(cfg.Destinations.Webhook))
	for name, target := range cfg.Destinations.Webhook {
		if target.Role != "enforcement" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// EnforcementNames returns all configured enforcement destinations.
func (cfg Config) EnforcementNames() []string {
	names := slices.Collect(maps.Keys(cfg.Destinations.Cloudflare))
	for name, target := range cfg.Destinations.Webhook {
		if target.Role == "enforcement" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// Select returns a catalog containing only the named destinations.
func (d Destinations) Select(names []string) (Destinations, error) {
	selected := Destinations{
		MaxAttempts:       d.MaxAttempts,
		RetryInitialDelay: d.RetryInitialDelay,
		RetryMaxDelay:     d.RetryMaxDelay,
		Webhook:           make(map[string]WebhookTarget),
		Cloudflare:        make(map[string]CloudflareTarget),
	}
	for _, name := range names {
		if target, exists := d.Webhook[name]; exists {
			selected.Webhook[name] = target
			continue
		}
		if target, exists := d.Cloudflare[name]; exists {
			selected.Cloudflare[name] = target
			continue
		}
		return Destinations{}, fmt.Errorf("unknown destination %q; reconcile outstanding obligations before removing it", name)
	}

	return selected, nil
}

// validateRouting checks named references and rejects ambiguous provider roles.
func (cfg Config) validateRouting() error {
	if err := cfg.validateReferences("manual.destinations", cfg.Manual.Destinations, false); err != nil {
		return err
	}
	if err := cfg.validateReferences("manual.notify", cfg.Manual.Notify, true); err != nil {
		return err
	}
	for _, rule := range cfg.Rules.Ordered() {
		if rule.Actions.Ban.Duration > 0 && len(rule.Actions.Ban.Destinations) == 0 {
			return fmt.Errorf("rule %q: ban requires at least one destination", rule.Name)
		}
		if err := cfg.validateReferences("rule "+rule.Name+" ban.destinations", rule.Actions.Ban.Destinations, false); err != nil {
			return err
		}
		if err := cfg.validateReferences("rule "+rule.Name+" notify", rule.Actions.Notify, true); err != nil {
			return err
		}
	}

	return nil
}

// validateReferences checks a unique list against the catalog and its selected role.
func (cfg Config) validateReferences(scope string, names []string, notify bool) error {
	seen := make(map[string]struct{}, len(names))
	notifiers := cfg.NotificationNames()
	for _, name := range names {
		if _, exists := seen[name]; exists {
			return fmt.Errorf("%s: duplicate destination %q", scope, name)
		}
		seen[name] = struct{}{}
		_, webhook := cfg.Destinations.Webhook[name]
		_, cloudflare := cfg.Destinations.Cloudflare[name]
		if !webhook && !cloudflare {
			return fmt.Errorf("%s: unknown destination %q", scope, name)
		}
		if notify && (!webhook || !slices.Contains(notifiers, name)) {
			return fmt.Errorf("%s: destination %q cannot notify (expected notification webhook)", scope, name)
		}
		if !notify && slices.Contains(notifiers, name) {
			return fmt.Errorf("%s: destination %q cannot enforce (notification webhook)", scope, name)
		}
	}

	return nil
}

// Catalog returns only safe manual action metadata.
func (cfg Config) Catalog(observeOnly bool) model.DestinationCatalog {
	catalog := model.DestinationCatalog{
		Items:       make([]model.Destination, 0, len(cfg.Destinations.Cloudflare)+len(cfg.Destinations.Webhook)),
		Defaults:    model.ManualRouting{Destinations: slices.Clone(cfg.Manual.Destinations), Notify: slices.Clone(cfg.Manual.Notify)},
		ObserveOnly: observeOnly,
	}
	for _, name := range cfg.EnforcementNames() {
		provider := "webhook"
		if _, ok := cfg.Destinations.Cloudflare[name]; ok {
			provider = "cloudflare"
		}
		catalog.Items = append(catalog.Items, model.Destination{Name: name, Provider: provider, Role: "enforcement"})
	}
	for _, name := range cfg.NotificationNames() {
		catalog.Items = append(catalog.Items, model.Destination{Name: name, Provider: "webhook", Role: "notification"})
	}
	slices.SortFunc(catalog.Items, func(a, b model.Destination) int { return strings.Compare(a.Name, b.Name) })
	return catalog
}
