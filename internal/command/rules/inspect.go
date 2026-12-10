package rules

import (
	"github.com/gi8lino/keycloak-warden/internal/command/output"
	"github.com/gi8lino/keycloak-warden/rules"
)

// definition represents a rule in its configuration format, with readable durations.
type definition struct {
	// Selector contains the event matching criteria.
	Selector selector `json:"selector" yaml:"selector"`
	// Aggregation contains the counting criteria.
	Aggregation aggregation `json:"aggregation" yaml:"aggregation"`
	// Actions contains the default effects beyond recording incidents.
	Actions actions `json:"actions" yaml:"actions"`
}

// selector represents event matching fields in YAML and JSON output.
type selector struct {
	// Kind is the user or admin event category.
	Kind string `json:"kind" yaml:"kind"`
	// Events identifies eligible user event types.
	Events []string `json:"events,omitempty" yaml:"events,omitempty"`
	// Operations identifies eligible administrative operations.
	Operations []string `json:"operations,omitempty" yaml:"operations,omitempty"`
	// Resources identifies eligible administrative resources.
	Resources []string `json:"resources,omitempty" yaml:"resources,omitempty"`
	// SuccessOnly excludes failed events when true.
	SuccessOnly bool `json:"success-only,omitempty" yaml:"success-only,omitempty"`
}

// aggregation represents counting fields with a human-readable window.
type aggregation struct {
	// GroupBy identifies the counting key.
	GroupBy string `json:"group-by" yaml:"group-by"`
	// Distinct optionally counts distinct identities or addresses.
	Distinct string `json:"distinct,omitempty" yaml:"distinct,omitempty"`
	// Threshold is the qualifying count.
	Threshold int `json:"threshold" yaml:"threshold"`
	// Window is the counting duration.
	Window string `json:"window" yaml:"window"`
}

// actions represents the optional ban and notification settings.
type actions struct {
	// Ban is the default ban action, omitted for monitoring rules.
	Ban *banAction `json:"ban,omitempty" yaml:"ban,omitempty"`
	// Notify lists configured notification destinations.
	Notify []string `json:"notify,omitempty" yaml:"notify,omitempty"`
}

// banAction presents a duration in configuration syntax.
type banAction struct {
	// Duration is the requested ban duration.
	Duration string `json:"duration" yaml:"duration"`
	// Destinations lists the selected targets.
	Destinations []string `json:"destinations" yaml:"destinations"`
}

// Inspect writes the complete default rule definition in the selected output format.
func Inspect(name string, write output.Writer) error {
	rule, err := rules.Load(name)
	if err != nil {
		return err
	}

	var ban *banAction
	if rule.Actions.Ban.Duration > 0 {
		ban = &banAction{
			Duration:     rule.Actions.Ban.Duration.String(),
			Destinations: rule.Actions.Ban.Destinations,
		}
	}

	return write(definition{
		Selector: selector{
			Kind:        rule.Selector.Kind,
			Events:      rule.Selector.Events,
			Operations:  rule.Selector.Operations,
			Resources:   rule.Selector.Resources,
			SuccessOnly: rule.Selector.SuccessOnly,
		},
		Aggregation: aggregation{
			GroupBy:   rule.Aggregation.GroupBy,
			Distinct:  rule.Aggregation.Distinct,
			Threshold: rule.Aggregation.Threshold,
			Window:    rule.Aggregation.Window.String(),
		},
		Actions: actions{
			Ban:    ban,
			Notify: rule.Actions.Notify,
		},
	})
}
