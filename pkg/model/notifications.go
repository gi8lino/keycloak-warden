package model

import "time"

// NotificationKind identifies the event that caused an occurrence notification.
type NotificationKind string

const (
	// NotificationIncident reports a detection threshold crossing.
	NotificationIncident NotificationKind = "incident"
	// NotificationManualBan reports a committed manual ban request.
	NotificationManualBan NotificationKind = "manual-ban"
	// NotificationManualRelease reports a committed manual release.
	NotificationManualRelease NotificationKind = "manual-release"
	// NotificationBanExpired reports an effective destination ban expiring.
	NotificationBanExpired NotificationKind = "ban-expired"
)

// Valid reports whether the kind identifies a supported notification occurrence.
func (k NotificationKind) Valid() bool {
	switch k {
	case NotificationIncident, NotificationManualBan, NotificationManualRelease, NotificationBanExpired:
		return true
	default:
		return false
	}
}

// Notification is the immutable occurrence sent to a notification webhook.
// Exactly one of Incident, Manual and Expiry is present, according to Kind.
type Notification struct {
	// ID identifies this occurrence independently of each delivery.
	ID string `json:"id"`
	// Kind identifies the originating workflow.
	Kind NotificationKind `json:"kind"`
	// At is the time of the committed action or threshold hit.
	At time.Time `json:"at"`
	// Incident contains detection context for incident notifications.
	Incident *Incident `json:"incident,omitempty"`
	// Manual contains the committed administrative action for manual notifications.
	Manual *ManualAction `json:"manual,omitempty"`
	// Expiry contains the committed automatic release.
	Expiry *Expiry `json:"expiry,omitempty"`
}

// ManualAction describes an administrative request, not external delivery success.
type ManualAction struct {
	// Decision is the aggregate desired state after the request.
	Decision Decision `json:"decision"`
	// Destinations identifies the targets selected by the operation.
	Destinations []string `json:"destinations"`
	// Reason is the supplied explanation for a manual ban.
	Reason string `json:"reason,omitempty"`
	// RequestedUntil is the requested manual expiry, absent for releases.
	RequestedUntil *time.Time `json:"requestedUntil,omitempty"`
}

// Expiry describes a committed timed release, not external delivery success.
type Expiry struct {
	// Decision is the resulting aggregate desired state.
	Decision Decision `json:"decision"`
	// Destinations identifies the expired enforcement targets.
	Destinations []string `json:"destinations"`
}

// NotificationDelivery describes one retained occurrence delivery.
type NotificationDelivery struct {
	// ID identifies the delivery independently of its occurrence.
	ID string `json:"id" yaml:"id"`
	// OccurrenceID identifies the original immutable notification occurrence.
	OccurrenceID string `json:"occurrenceId" yaml:"occurrenceId"`
	// Kind identifies the originating workflow.
	Kind NotificationKind `json:"kind" yaml:"kind"`
	// Destination is the configured webhook name.
	Destination string `json:"destination" yaml:"destination"`
	// Status is pending, retrying, delivered or exhausted.
	Status DeliveryStatus `json:"status" yaml:"status"`
	// Attempts counts all completed sends across retry cycles.
	Attempts int `json:"attempts" yaml:"attempts"`
	// NextAt is the scheduled retry or initial send time when pending.
	NextAt *time.Time `json:"nextAt,omitempty" yaml:"nextAt,omitempty"`
	// CompletedAt records the terminal completion time.
	CompletedAt *time.Time `json:"completedAt,omitempty" yaml:"completedAt,omitempty"`
	// LastError reports the latest recorded failed send, when available.
	LastError string `json:"lastError,omitempty" yaml:"lastError,omitempty"`
	// LastAttemptAt records the latest recorded send completion.
	LastAttemptAt *time.Time `json:"lastAttemptAt,omitempty" yaml:"lastAttemptAt,omitempty"`
}

// NotificationPage is a cursor-paginated list of incident deliveries.
type NotificationPage struct {
	// Items contains newest deliveries first.
	Items []NotificationDelivery `json:"items" yaml:"items"`
	// NextBeforeID is the exclusive cursor for the next page.
	NextBeforeID string `json:"nextBeforeId,omitempty" yaml:"nextBeforeId,omitempty"`
}

// NotificationAttempt records one completed outbound send.
type NotificationAttempt struct {
	// Number is the lifetime attempt number.
	Number int `json:"number" yaml:"number"`
	// CompletedAt records when the send completed.
	CompletedAt time.Time `json:"completedAt" yaml:"completedAt"`
	// Error describes a failed send; empty indicates acknowledgement.
	Error string `json:"error,omitempty" yaml:"error,omitempty"`
}

// NotificationAttemptPage contains a bounded page of recorded sends.
type NotificationAttemptPage struct {
	// Items contains attempts newest first.
	Items []NotificationAttempt `json:"items" yaml:"items"`
	// NextBeforeNumber is the exclusive cursor for older attempts.
	NextBeforeNumber int64 `json:"nextBeforeNumber,omitempty" yaml:"nextBeforeNumber,omitempty"`
}

// NotificationRetryRequest identifies the operator requesting a fresh attempt budget.
type NotificationRetryRequest struct {
	// Actor is asserted by the authenticated administrative caller.
	Actor string `json:"actor" yaml:"actor"`
}
