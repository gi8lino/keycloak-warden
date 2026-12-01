package model

import "time"

// Acknowledgement identifies the last successfully delivered decision revision.
type Acknowledgement struct {
	// DesiredRevision identifies the current destination-specific desired revision.
	DesiredRevision int64 `json:"desiredRevision" yaml:"desiredRevision"`
	// State is the desired state at this destination.
	State DecisionState `json:"state" yaml:"state"`
	// ExpiresAt is the destination-specific expiry.
	ExpiresAt time.Time `json:"expiresAt" yaml:"expiresAt"`
	// Destination identifies the configured provider instance.
	Destination string `json:"destination" yaml:"destination"`
	// Revision is the latest revision acknowledged by this destination.
	Revision int64 `json:"acknowledgedRevision" yaml:"acknowledgedRevision"`
}
