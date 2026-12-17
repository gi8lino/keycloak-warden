package config

import (
	"errors"
	"io"
	"os"

	"go.yaml.in/yaml/v4"
)

// fileConfig is the unresolved YAML representation of Warden configuration.
type fileConfig struct {
	// ProtectedIPs lists addresses exempt from bans.
	ProtectedIPs []string `yaml:"protected-ips"`
	// Rules contains custom definitions and built-in overrides.
	Rules map[string]ruleConfig `yaml:"rules"`
	// Delivery contains shared delivery policy.
	Delivery Delivery `yaml:"delivery"`
	// Destinations holds the typed provider definitions.
	Destinations Destinations `yaml:"destinations"`
	// Manual contains defaults for operator actions.
	Manual Manual `yaml:"manual"`
}

// Load reads one strict YAML document and resolves enabled detection rules.
func Load(path string) (Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}

	defer file.Close() // nolint:errcheck

	var raw fileConfig

	loader, err := yaml.NewLoader(file, yaml.WithKnownFields(), yaml.WithUniqueKeys())
	if err != nil {
		return Config{}, errors.New("invalid Warden YAML: cannot initialize loader")
	}

	if err := loader.Load(&raw); err != nil {
		return Config{}, errors.New("invalid Warden YAML: check field names, types and duplicates")
	}

	if err := loader.Load(new(any)); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("expected one YAML document")
	}

	rules, err := resolveRules(raw.Rules)
	if err != nil {
		return Config{}, err
	}

	return Config{
		ProtectedIPs: raw.ProtectedIPs,
		Rules:        rules,
		Delivery:     raw.Delivery,
		Destinations: raw.Destinations,
		Manual:       raw.Manual,
	}, nil
}
