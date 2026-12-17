package bans

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// Transaction exposes the persisted facts needed to evaluate ban policy atomically.
// Its implementation commits or rolls back together with the originating operation.
type Transaction interface {
	// EnsureDecision creates the stable identity used by independent ban sources.
	EnsureDecision(context.Context, string) error
	// Source reads an existing source, including one which has already expired.
	Source(context.Context, string, model.SourceKind, string) (model.Source, bool, error)
	// PutSource persists the source exactly as supplied by the application.
	PutSource(context.Context, string, model.Source) error
	// Decision reads the current desired state for an address.
	Decision(context.Context, string) (model.Decision, error)
	// Sources reads the active reasons for a decision at the supplied time.
	Sources(context.Context, string, time.Time) ([]model.Source, error)
	// DestinationDecisions reads each destination’s persisted desired state.
	DestinationDecisions(context.Context, string) (map[string]model.Decision, error)
	// RememberExpiryRecipients persists eligible recipients for an effective destination ban.
	RememberExpiryRecipients(context.Context, string, []string, []string) error
	// TakeExpiryRecipients removes and returns subscriptions for a released destination.
	TakeExpiryRecipients(context.Context, string, string) ([]string, error)
	// EnqueueNotification stores an occurrence atomically with the decision.
	EnqueueNotification(context.Context, model.Notification, []string) error
	// SaveDecision persists the aggregate journal revision and only changed destination states.
	SaveDecision(context.Context, model.Decision, []model.Source, model.ChangeCause, map[string]model.Decision) error
}

// MutationTransaction adds storage operations used by administrative and expiry workflows.
type MutationTransaction interface {
	Transaction
	// DecisionByID loads a persisted decision for administrative release.
	DecisionByID(context.Context, string) (model.Decision, error)
	// DeleteSources clears selected reasons for an address, or all when targets is nil.
	DeleteSources(context.Context, string, []string) error
	// AdvanceBanGeneration resets counting for selected destinations, or all when targets is nil.
	AdvanceBanGeneration(context.Context, string, []string) error
	// ExpiredSourceIPs lists addresses that require expiry reconciliation.
	ExpiredSourceIPs(context.Context, time.Time) ([]string, error)
	// DeleteExpiredSources removes elapsed sources at the given time.
	DeleteExpiredSources(context.Context, time.Time) error
	// Record returns the decision and its sources within the transaction.
	Record(context.Context, string, time.Time) (model.Record, error)
}

// ExtendSource applies the non-shortening expiry policy before persisting a source.
func ExtendSource(ctx context.Context, tx Transaction, ip string, source model.Source) error {
	if source.Destination == "" {
		return errors.New("ban source destination is required")
	}

	if err := tx.EnsureDecision(ctx, ip); err != nil {
		return err
	}

	previous, exists, err := tx.Source(ctx, ip, source.Kind, source.Destination)
	if err != nil {
		return err
	}

	if exists {
		source.ExpiresAt = ExtendExpiry(previous.ExpiresAt, source.ExpiresAt)
	}

	return tx.PutSource(ctx, ip, source)
}

// ReconcileDecision evaluates the sources in the application and persists the result.
func ReconcileDecision(
	ctx context.Context,
	tx Transaction,
	ip string,
	now time.Time,
) (model.Decision, bool, error) {
	return ReconcileDecisionWithCause(ctx, tx, ip, now, model.ChangeReconciled)
}

// ReconcileDecisionWithCause records why this effective revision changed.
func ReconcileDecisionWithCause(
	ctx context.Context,
	tx Transaction,
	ip string,
	now time.Time,
	cause model.ChangeCause,
) (model.Decision, bool, error) {
	previous, err := tx.Decision(ctx, ip)
	if err != nil {
		return model.Decision{}, false, err
	}

	sources, err := tx.Sources(ctx, ip, now)
	if err != nil {
		return model.Decision{}, false, err
	}

	next, changed := Reconcile(previous, sources, now)

	current, err := tx.DestinationDecisions(ctx, ip)
	if err != nil {
		return model.Decision{}, false, err
	}

	updates := reconcileDestinations(previous, current, sources, now)

	if !changed && len(updates) == 0 {
		return next, false, nil
	}
	// The aggregate revision orders audit history; each changed destination adopts
	// that revision independently. Unchanged targets retain their retry state.
	next.Revision = previous.Revision + 1
	for name, desired := range updates {
		desired.Revision = next.Revision
		updates[name] = desired
	}

	if err := tx.SaveDecision(ctx, next, sources, cause, updates); err != nil {
		return model.Decision{}, false, err
	}

	if err := notifyExpiredDestinations(ctx, tx, next, current, updates, now, cause); err != nil {
		return model.Decision{}, false, err
	}

	return next, true, nil
}

// reconcileDestinations derives only changed destination states from active sources.
func reconcileDestinations(previous model.Decision, current map[string]model.Decision, sources []model.Source, now time.Time) map[string]model.Decision {
	byDestination := make(map[string][]model.Source)
	for _, source := range sources {
		byDestination[source.Destination] = append(byDestination[source.Destination], source)
	}
	for name := range current {
		if _, exists := byDestination[name]; !exists {
			byDestination[name] = nil
		}
	}

	updates := make(map[string]model.Decision)
	for _, name := range slices.Sorted(maps.Keys(byDestination)) {
		prior, exists := current[name]
		if !exists {
			prior = model.Decision{
				ID:    previous.ID,
				IP:    previous.IP,
				State: model.DecisionUnbanned,
			}
		}
		desired, modified := Reconcile(prior, byDestination[name], now)
		if modified {
			updates[name] = desired
		}
	}

	return updates
}

// notifyExpiredDestinations consumes release subscriptions and queues automatic expiry notifications.
func notifyExpiredDestinations(ctx context.Context, tx Transaction, next model.Decision, current, updates map[string]model.Decision, now time.Time, cause model.ChangeCause) error {
	for _, name := range slices.Sorted(maps.Keys(updates)) {
		if updates[name].State != model.DecisionUnbanned || current[name].State != model.DecisionBanned {
			continue
		}

		recipients, err := tx.TakeExpiryRecipients(ctx, next.IP, name)
		if err != nil {
			return err
		}

		if !expiredAutomatically(cause, current[name], now) || len(recipients) == 0 {
			continue
		}

		if err := tx.EnqueueNotification(ctx, model.Notification{
			Kind: model.NotificationBanExpired,
			At:   now.UTC(),
			Expiry: &model.Expiry{
				Decision:     next,
				Destinations: []string{name},
			},
		}, recipients); err != nil {
			return err
		}
	}

	return nil
}

// ReconcileElapsed closes a previous effective ban before a new action can renew it.
// Other expired source rows are cleaned up by the scheduled expiry workflow.
func ReconcileElapsed(ctx context.Context, tx Transaction, ip string, now time.Time) error {
	current, err := tx.DestinationDecisions(ctx, ip)
	if err != nil {
		return err
	}

	for _, decision := range current {
		if decision.State == model.DecisionBanned && !decision.ExpiresAt.After(now) {
			_, _, err := ReconcileDecisionWithCause(ctx, tx, ip, now, model.ChangeExpiry)
			return err
		}
	}

	return nil
}

// expiredAutomatically distinguishes a timed release from an explicit operator release.
func expiredAutomatically(cause model.ChangeCause, previous model.Decision, now time.Time) bool {
	return cause != model.ChangeRelease && !previous.ExpiresAt.After(now)
}
