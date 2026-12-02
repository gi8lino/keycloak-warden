package model

// ManualRouting selects configured destinations for a single operator action.
// Nil uses defaults (all active targets for release); an empty notify list suppresses notifications.
type ManualRouting struct {
	// Destinations selects enforcement targets.
	Destinations []string `json:"destinations"`
	// Notify selects notification recipients.
	Notify []string `json:"notify"`
}

// Destination describes a configured destination without revealing credentials.
type Destination struct {
	// Name is the globally unique configured identifier.
	Name string `json:"name"`
	// Provider identifies the configured provider type.
	Provider string `json:"provider"`
	// Role identifies enforcement or notification.
	Role string `json:"role"`
}

// DestinationCatalog describes manual action choices and defaults.
type DestinationCatalog struct {
	// Items lists configured destinations in name order.
	Items []Destination `json:"items"`
	// Defaults selects manual ban targets and notification recipients.
	Defaults ManualRouting `json:"defaults"`
	// ObserveOnly prevents new bans while retaining notification configuration.
	ObserveOnly bool `json:"observeOnly"`
}

// CreateBanRequest is the JSON body for a manual ban.
type CreateBanRequest struct {
	// ManualRouting selects enforcement destinations and notification recipients.
	ManualRouting
	// IP is the address requested by the operator.
	IP string `json:"ipAddress"`
	// Duration specifies how long the requested manual block should last.
	Duration string `json:"duration"`
	// Reason records the operator explanation for the requested block.
	Reason string `json:"reason"`
}

// RetryRequest identifies exactly one exhausted current-revision delivery.
type RetryRequest struct {
	// DecisionID identifies the stable decision.
	DecisionID string `json:"decisionId"`
	// Revision prevents stale operator actions from retrying newer decisions.
	Revision int64 `json:"revision"`
	// Destination identifies the configured target.
	Destination string `json:"destination"`
	// Actor is the identity asserted by the authenticated administrative caller.
	Actor string `json:"actor"`
}

// RetryResponse reports whether a delivery retry was queued.
type RetryResponse struct {
	// Queued indicates that the retry was accepted.
	Queued bool `json:"queued"`
}
