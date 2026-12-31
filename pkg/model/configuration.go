package model

// Configuration exposes active detection rules and public routing metadata.
type Configuration struct {
	// Rules lists enabled rules in evaluation order.
	Rules []DetectionRule `json:"rules"`
	// Destinations contains provider names, roles, mode and manual defaults.
	Destinations DestinationCatalog `json:"destinations"`
}

// DetectionRule describes the effective selectors, counting policy and actions.
type DetectionRule struct {
	// Name identifies the rule in incidents.
	Name string `json:"name"`
	// Kind selects user or admin events.
	Kind string `json:"kind"`
	// Events limits the user event types.
	Events []string `json:"events,omitempty"`
	// Operations limits the administrative operations.
	Operations []string `json:"operations,omitempty"`
	// Resources limits the administrative resources.
	Resources []string `json:"resources,omitempty"`
	// SuccessOnly excludes events with an error.
	SuccessOnly bool `json:"successOnly"`
	// GroupBy identifies the key used to count events.
	GroupBy string `json:"groupBy"`
	// Distinct selects the values counted once per window.
	Distinct string `json:"distinct,omitempty"`
	// Threshold is the count that triggers an incident.
	Threshold int `json:"threshold"`
	// Window is the sliding observation interval.
	Window string `json:"window"`
	// BanDuration is absent when the rule does not request a ban.
	BanDuration string `json:"banDuration,omitempty"`
	// Destinations lists the enforcement targets.
	Destinations []string `json:"destinations,omitempty"`
	// Notify lists the notification targets.
	Notify []string `json:"notify,omitempty"`
}
