package notifications

import (
	"context"
	"errors"
	"strings"
	"time"
)

var (
	// ErrNotFound indicates that the notification delivery does not exist.
	ErrNotFound = errors.New("notification delivery not found")
	// ErrRetryInvalid indicates a malformed notification retry request.
	ErrRetryInvalid = errors.New("invalid notification retry request")
	// ErrRetryConflict indicates an occurrence cannot safely be retried.
	ErrRetryConflict = errors.New("notification is not eligible for retry")
)

// RetryStore persists explicit retries and verifies routing identity atomically.
type RetryStore interface {
	// RetryNotification requeues an exhausted delivery only for its original destination identity.
	RetryNotification(context.Context, string, string, map[string]string, time.Time) error
}

// RetryService validates operator requests and owns the configured destination identities.
type RetryService struct {
	// store owns the durable notification queue and retry journal.
	store RetryStore
	// identities contains only currently configured destinations.
	identities map[string]string
}

// NewRetryService snapshots the current destination identities for retry admission.
func NewRetryService(store RetryStore, targets map[string]Target) *RetryService {
	identities := make(map[string]string, len(targets))
	for name, target := range targets {
		identities[name] = target.Identity
	}

	return &RetryService{
		store:      store,
		identities: identities,
	}
}

// Retry gives one retained exhausted occurrence a fresh attempt budget.
func (s *RetryService) Retry(ctx context.Context, id string, actor string, now time.Time) error {
	actor = strings.TrimSpace(actor)
	if !validActor(actor) {
		return ErrRetryInvalid
	}

	return s.store.RetryNotification(ctx, id, actor, s.identities, now)
}

// validActor reports whether the operator identity is valid.
func validActor(actor string) bool {
	return actor != "" && // Require an actor after trimming.
		len(actor) <= 512 && // Limit the actor to 512 bytes.
		!strings.ContainsAny(actor, "\x00\r\n\t") // Reject NUL, CR, LF and tab characters.
}

// CanRetry requires an exhausted occurrence and an unchanged, still-configured destination.
// Storage must evaluate this policy inside the transaction that requeues the occurrence.
func CanRetry(state, originalIdentity, configuredIdentity string) bool {
	return state == Exhausted &&
		originalIdentity != "" &&
		originalIdentity == configuredIdentity
}
