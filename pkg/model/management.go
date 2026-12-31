package model

import "time"

// BanFilter selects current decisions across the retained ban directory.
type BanFilter struct {
	// Page starts at one. Zero requests the first page.
	Page int
	// State selects active, expired, released, all decisions, recorded events or the combined overview.
	State string
	// Search matches an address, reason or linked Keycloak context.
	Search string
	// Source selects a manual or automatic source.
	Source string
	// Destination limits the current delivery targets.
	Destination string
	// Enforcement selects the worst current delivery state.
	Enforcement string
}

// BanSummary combines current enforcement with the latest linked Keycloak incident.
type BanSummary struct {
	// RecordedID identifies an event without a retained decision.
	RecordedID string `json:"recordedId,omitempty"`
	// Subject is the address or aggregation key shown for a standalone event.
	Subject string `json:"subject,omitempty"`
	// At is the latest linked observation or decision change.
	At time.Time `json:"at"`
	// Decision identifies the current version of the IP ban.
	Decision Decision `json:"decision"`
	// State distinguishes manual release from expiry.
	State string `json:"state"`
	// Enforcement is the most urgent current delivery state across destinations.
	Enforcement string `json:"enforcement"`
	// Reason is the latest retained nonempty source explanation.
	Reason string `json:"reason,omitempty"`
	// Rule names the last linked detection rule.
	Rule string `json:"rule,omitempty"`
	// RealmID identifies the realm of the last linked incident.
	RealmID string `json:"realmId,omitempty"`
}

// BanDetails describes one current decision and its linked incident in a single snapshot.
type BanDetails struct {
	// Record contains the active sources, acknowledgements and current deliveries.
	Record
	// State distinguishes expired and released decisions.
	State string `json:"state"`
	// Enforcement summarizes the current destinations.
	Enforcement string `json:"enforcement"`
	// Incident is the latest retained incident linked by decision ID.
	Incident *Incident `json:"incident,omitempty"`
}

// Review combines a ban or standalone observation with its retained timeline.
type Review struct {
	// Ban is absent for standalone events.
	Ban *BanDetails `json:"ban,omitempty"`
	// Recorded holds the standalone event when no ban exists.
	Recorded *Incident `json:"recorded,omitempty"`
	// Timeline includes related notifications and delivery attempts.
	Timeline ActivityPage `json:"timeline"`
}

// BanPage is ordered by most recent change and stable ID.
type BanPage struct {
	// Items contains at most one row per retained decision.
	Items []BanSummary `json:"items"`
	// Page is the current one-based page.
	Page int `json:"page"`
	// NextPage is zero at the end.
	NextPage int `json:"nextPage,omitempty"`
}

// ActivityEvent relates a retained event to its decision when known.
type ActivityEvent struct {
	TimelineEvent
	// DecisionID is absent for observations without enforcement.
	DecisionID string `json:"decisionId,omitempty"`
	// IP is the address recorded for this event.
	IP string `json:"ipAddress,omitempty"`
	// Reference identifies a linked incident or notification delivery.
	Reference string `json:"reference,omitempty"`
}

// ActivityPage contains newest-first events across one or all decisions.
type ActivityPage struct {
	// Items contains the selected audit events.
	Items []ActivityEvent `json:"items"`
	// Page is the current one-based page.
	Page int `json:"page"`
	// NextPage is zero at the end.
	NextPage int `json:"nextPage,omitempty"`
}

// SystemStatus combines worker state, maintenance schedules and delivery health.
type SystemStatus struct {
	// Workers reports current processing state.
	Workers Workers `json:"workers"`
	// Maintenance reports scheduled and manual tasks.
	Maintenance Maintenance `json:"maintenance"`
	// Destinations reports enforcement progress by target.
	Destinations []DestinationHealth `json:"destinations"`
}
