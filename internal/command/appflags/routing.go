package appflags

import (
	"github.com/containeroo/tinyflags"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// RegisterManualRouting registers optional selections while preserving omitted versus empty lists.
func RegisterManualRouting(command *tinyflags.Command) func() model.ManualRouting {
	destinations := command.StringSlice("destinations", nil, "Comma-separated enforcement destinations").AllowEmpty().Value()
	notify := command.StringSlice("notify", nil, "Comma-separated notification destinations; empty suppresses notifications").AllowEmpty().Value()
	return func() model.ManualRouting {
		return model.ManualRouting{
			Destinations: normalizeSelection(*destinations),
			Notify:       normalizeSelection(*notify),
		}
	}
}

// normalizeSelection distinguishes an omitted flag from an explicitly empty list.
func normalizeSelection(values []string) []string {
	if len(values) == 0 {
		return nil
	}

	if len(values) == 1 && values[0] == "" {
		return []string{}
	}
	return values
}
