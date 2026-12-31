package endpoint

import (
	"net/http"

	"github.com/gi8lino/keycloak-warden/internal/application/detection"
	httpresponse "github.com/gi8lino/keycloak-warden/internal/http/response"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// Configuration projects the running rules without reading provider credentials or templates.
func Configuration(service BanAdministration, rules []detection.Rule) http.HandlerFunc {
	visible := make([]model.DetectionRule, 0, len(rules))
	for _, rule := range rules {
		visible = append(visible, describeRule(rule))
	}

	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		httpresponse.Respond(w, http.StatusOK, model.Configuration{
			Rules:        visible,
			Destinations: service.Destinations(),
		})
	}
}

// describeRule selects the fields used to explain an incident and its routing.
func describeRule(rule detection.Rule) model.DetectionRule {
	selector := rule.Selector
	count := rule.Aggregation
	ban := rule.Actions.Ban

	result := model.DetectionRule{
		Name:         rule.Name,
		Kind:         selector.Kind,
		Events:       selector.Events,
		Operations:   selector.Operations,
		Resources:    selector.Resources,
		SuccessOnly:  selector.SuccessOnly,
		GroupBy:      count.GroupBy,
		Distinct:     count.Distinct,
		Threshold:    count.Threshold,
		Window:       count.Window.String(),
		Destinations: ban.Destinations,
		Notify:       rule.Actions.Notify,
	}
	if ban.Duration > 0 {
		result.BanDuration = ban.Duration.String()
	}

	return result
}
