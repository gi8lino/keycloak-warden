// Package config defines Warden's detection and destination configuration.
package config

import (
	"fmt"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/application/detection"
)

// Destinations groups named external destinations and shared delivery policy.
type Destinations struct {
	// MaxAttempts limits attempts per revision or occurrence; omission uses the default.
	MaxAttempts *int `yaml:"max-attempts"`
	// RetryInitialDelay overrides the initial retry pause.
	RetryInitialDelay time.Duration `yaml:"retry-initial-delay"`
	// RetryMaxDelay overrides the maximum retry pause.
	RetryMaxDelay time.Duration `yaml:"retry-max-delay"`
	// Webhook maps names to outbound HTTP destinations.
	Webhook map[string]WebhookTarget `yaml:"webhook"`
	// Cloudflare maps names to Cloudflare zones.
	Cloudflare map[string]CloudflareTarget `yaml:"cloudflare"`
}

// WebhookTarget configures an outbound HTTP destination.
type WebhookTarget struct {
	// Role selects the webhook payload contract: notification (default) or enforcement.
	Role string `yaml:"role"`
	// MaxAttempts limits delivery attempts per revision or incident; omission inherits the default.
	MaxAttempts *int `yaml:"max-attempts"`
	// URL is the resolvable outbound webhook endpoint.
	URL string `yaml:"url"`
	// Headers maps literal HTTP header names to resolvable values.
	Headers map[string]string `yaml:"headers"`
	// BodyTemplate optionally resolves to a Go text/template for the JSON request body.
	// When unset, the destination uses its default payload format.
	BodyTemplate string `yaml:"body-template"`
	// TemplateVars maps template-visible names to destination-specific resolver values.
	TemplateVars map[string]string `yaml:"template-vars"`
	// Response optionally overrides accepted HTTP statuses and validates response bodies.
	// A nil response accepts HTTP 2xx.
	Response *WebhookResponse `yaml:"response"`
}

// CloudflareTarget configures one Cloudflare zone destination.
type CloudflareTarget struct {
	// MaxAttempts limits delivery attempts per revision; omission inherits the default.
	MaxAttempts *int `yaml:"max-attempts"`
	// APIToken authorizes Cloudflare API requests and supports resolver references.
	APIToken string `yaml:"api-token"`
	// ZoneID identifies the Cloudflare zone and supports resolver references.
	ZoneID string `yaml:"zone-id"`
}

// Config contains detection and action destination configuration from YAML.
type Config struct {
	// ProtectedIPs lists addresses and CIDRs exempt from bans.
	ProtectedIPs []string `yaml:"protected-ips"`
	// Rules contains the resolved, enabled detection rules.
	Rules detection.Rules `yaml:"rules"`
	// Destinations is the shared named external destination catalog.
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

	if err := cfg.Destinations.Validate(); err != nil {
		return err
	}

	return cfg.validateRouting()
}

// ObservationWindow returns the longest configured counting window.
func (cfg Config) ObservationWindow() time.Duration {
	var window time.Duration

	for _, rule := range cfg.Rules {
		window = max(window, rule.Aggregation.Window)
	}

	return window
}
