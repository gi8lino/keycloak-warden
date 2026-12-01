package rules

import (
	"github.com/gi8lino/keycloak-warden/internal/command/output"
	"github.com/gi8lino/keycloak-warden/rules"
)

// Summary presents a built-in rule's default counting and ban settings.
type Summary struct {
	// Name identifies the built-in rule.
	Name string `json:"name" yaml:"name"`
	// Kind identifies the event category.
	Kind string `json:"kind" yaml:"kind"`
	// Threshold is the qualifying count.
	Threshold int `json:"threshold" yaml:"threshold"`
	// Window is the default counting duration.
	Window string `json:"window" yaml:"window"`
	// Ban is the default ban duration, with 0s indicating monitoring only.
	Ban string `json:"ban" yaml:"ban"`
}

// List writes the sorted built-in catalog without contacting the server.
func List(write output.Writer) error {
	names, err := rules.Names()
	if err != nil {
		return err
	}

	items := make([]Summary, 0, len(names))
	for _, name := range names {
		rule, err := rules.Load(name)
		if err != nil {
			return err
		}

		items = append(items, Summary{
			Name:      name,
			Kind:      rule.Selector.Kind,
			Threshold: rule.Aggregation.Threshold,
			Window:    rule.Aggregation.Window.String(),
			Ban:       rule.Actions.Ban.Duration.String(),
		})
	}

	return write(items)
}
