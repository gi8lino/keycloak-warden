package ingestion_test

import "github.com/gi8lino/keycloak-warden/internal/application/detection"

// withTestDestinations assigns explicit routes to test fixture ban rules.
func withTestDestinations(rules []detection.Rule, destinations []string) []detection.Rule {
	for i := range rules {
		if rules[i].Actions.Ban.Duration > 0 {
			rules[i].Actions.Ban.Destinations = destinations
		}
	}

	return rules
}
