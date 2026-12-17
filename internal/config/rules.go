package config

import (
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/detection"
	"github.com/gi8lino/keycloak-warden/rules"
)

// ruleConfig describes a custom rule or overrides for a built-in rule.
// Pointer fields distinguish omitted settings from explicit zero values.
type ruleConfig struct {
	// Enabled defaults to true for custom rules and false for built-in rules.
	Enabled *bool `yaml:"enabled"`
	// Selector defines event matching for custom rules only.
	Selector *detection.Selector `yaml:"selector"`
	// Aggregation defines counting parameters and optional overrides.
	Aggregation aggregationConfig `yaml:"aggregation"`
	// Actions defines optional effects and overrides.
	Actions actionsConfig `yaml:"actions"`
}

// aggregationConfig distinguishes configurable counting values from omitted defaults.
type aggregationConfig struct {
	// GroupBy selects the aggregation key for custom rules only.
	GroupBy *string `yaml:"group-by"`
	// Distinct selects the optional distinct key for custom rules only.
	Distinct *string `yaml:"distinct"`
	// Threshold overrides the minimum qualifying count.
	Threshold *int `yaml:"threshold"`
	// Window overrides the counting window.
	Window *time.Duration `yaml:"window"`
}

// actionsConfig distinguishes explicit action overrides from inherited defaults.
type actionsConfig struct {
	// Ban replaces the entire ban action, including its destination list.
	Ban *detection.BanAction `yaml:"ban"`
	// Notify replaces the notification destinations; an empty list removes them.
	Notify *[]string `yaml:"notify"`
}

// resolveRules loads built-in defaults and returns only enabled runtime rules.
func resolveRules(configured map[string]ruleConfig) (detection.Rules, error) {
	resolved := make(detection.Rules, len(configured))

	for _, name := range slices.Sorted(maps.Keys(configured)) {
		entry := configured[name]

		rule, enabled, err := entry.resolve(name)
		if err != nil {
			return nil, err
		}

		if enabled {
			resolved[name] = rule
		}
	}

	return resolved, nil
}

// resolve applies explicitly supplied fields and protects built-in matching semantics.
func (c ruleConfig) resolve(name string) (detection.Rule, bool, error) {
	builtin := rules.IsBuiltin(name)
	rule := detection.Rule{Name: name}
	if builtin {
		var err error

		rule, err = rules.Load(name)
		if err != nil {
			return detection.Rule{}, false, err
		}

		if c.overridesBuiltinMatching() {
			return detection.Rule{}, false, fmt.Errorf("rule %q: built-in selectors, group-by and distinct cannot be overridden; define a custom rule instead", name)
		}
	}

	if c.Selector != nil {
		rule.Selector = *c.Selector
	}
	c.Aggregation.apply(&rule.Aggregation)
	c.Actions.apply(&rule.Actions)

	enabled := !builtin
	if c.Enabled != nil {
		enabled = *c.Enabled
	}

	return rule, enabled, nil
}

// apply copies explicitly configured aggregation fields into the effective rule.
func (c aggregationConfig) apply(aggregation *detection.Aggregation) {
	if c.GroupBy != nil {
		aggregation.GroupBy = *c.GroupBy
	}
	if c.Distinct != nil {
		aggregation.Distinct = *c.Distinct
	}
	if c.Threshold != nil {
		aggregation.Threshold = *c.Threshold
	}
	if c.Window != nil {
		aggregation.Window = *c.Window
	}
}

// apply copies explicitly configured action fields into the effective rule.
func (c actionsConfig) apply(actions *detection.Actions) {
	if c.Ban != nil {
		actions.Ban = *c.Ban
		actions.Ban.Destinations = slices.Clone(c.Ban.Destinations)
	}
	if c.Notify != nil {
		actions.Notify = slices.Clone(*c.Notify)
	}
}

// overridesBuiltinMatching reports changes that require a separate custom rule.
func (c ruleConfig) overridesBuiltinMatching() bool {
	return c.Selector != nil || c.Aggregation.GroupBy != nil || c.Aggregation.Distinct != nil
}
