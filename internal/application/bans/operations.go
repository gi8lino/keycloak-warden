package bans

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// Writer executes a domain workflow inside one atomic persistence transaction.
type Writer interface {
	// TransactDecision atomically applies source changes and decision reconciliation.
	TransactDecision(context.Context, func(MutationTransaction) error) error
}

// ApplyManualBan records a manual reason and reconciles its desired state atomically.
func ApplyManualBan(
	ctx context.Context,
	store Writer,
	ip string,
	until time.Time,
	reason string,
	now time.Time,
	targets []string,
	notify []string,
) (model.Record, error) {
	var record model.Record

	err := store.TransactDecision(ctx, func(tx MutationTransaction) error {
		var err error
		record, err = applyManualBan(ctx, tx, ip, until, reason, now, targets, notify)

		return err
	})
	if err != nil {
		return model.Record{}, err
	}

	return record, nil
}

// applyManualBan changes the manual source and builds the resulting record in one transaction.
func applyManualBan(
	ctx context.Context,
	tx MutationTransaction,
	ip string,
	until time.Time,
	reason string,
	now time.Time,
	targets []string,
	notify []string,
) (model.Record, error) {
	if len(targets) == 0 {
		return model.Record{}, ErrNoDestinations
	}

	if err := ReconcileElapsed(ctx, tx, ip, now); err != nil {
		return model.Record{}, err
	}

	for _, destination := range targets {
		if err := ExtendSource(ctx, tx, ip, model.Source{
			Kind:        model.SourceManual,
			Destination: destination,
			ExpiresAt:   until,
			Reason:      reason,
		}); err != nil {
			return model.Record{}, err
		}
	}

	decision, _, err := ReconcileDecisionWithCause(ctx, tx, ip, now, model.ChangeManual)
	if err != nil {
		return model.Record{}, err
	}

	if err := tx.EnqueueNotification(ctx, model.Notification{
		Kind: model.NotificationManualBan,
		At:   now.UTC(),
		Manual: &model.ManualAction{
			Decision:       decision,
			Destinations:   slices.Clone(targets),
			Reason:         reason,
			RequestedUntil: new(until.UTC()),
		},
	}, notify); err != nil {
		return model.Record{}, err
	}

	if err := tx.RememberExpiryRecipients(ctx, ip, targets, notify); err != nil {
		return model.Record{}, err
	}

	return tx.Record(ctx, decision.ID, now)
}

// ReleaseSources clears active reasons and starts a fresh observation generation.
func ReleaseSources(
	ctx context.Context,
	store Writer,
	id string,
	now time.Time,
	targets []string,
	notify []string,
) (model.Record, error) {
	var record model.Record

	err := store.TransactDecision(ctx, func(tx MutationTransaction) error {
		var err error
		record, err = releaseSources(ctx, tx, id, now, targets, notify)

		return err
	})
	if err != nil {
		return model.Record{}, err
	}

	return record, nil
}

// releaseSources validates the requested release and updates its sources and decision atomically.
func releaseSources(
	ctx context.Context,
	tx MutationTransaction,
	id string,
	now time.Time,
	targets []string,
	notify []string,
) (model.Record, error) {
	current, err := activeReleaseDecision(ctx, tx, id, now)
	if err != nil {
		return model.Record{}, err
	}

	if err := ReconcileElapsed(ctx, tx, current.IP, now); err != nil {
		return model.Record{}, err
	}

	released, err := releaseDestinations(ctx, tx, current.IP, targets)
	if err != nil {
		return model.Record{}, err
	}

	if err := tx.DeleteSources(ctx, current.IP, targets); err != nil {
		return model.Record{}, err
	}

	// Retain producer IDs for replay protection while resetting the count.
	if err := tx.AdvanceBanGeneration(ctx, current.IP, targets); err != nil {
		return model.Record{}, err
	}

	next, _, err := ReconcileDecisionWithCause(ctx, tx, current.IP, now, model.ChangeRelease)
	if err != nil {
		return model.Record{}, err
	}

	if err := tx.EnqueueNotification(ctx, model.Notification{
		Kind: model.NotificationManualRelease,
		At:   now.UTC(),
		Manual: &model.ManualAction{
			Decision:     next,
			Destinations: released,
		},
	}, notify); err != nil {
		return model.Record{}, err
	}

	return tx.Record(ctx, next.ID, now)
}

// ExpireSources atomically drops elapsed sources and records effective releases.
func ExpireSources(
	ctx context.Context,
	store Writer,
	now time.Time,
) ([]model.Decision, error) {
	var released []model.Decision

	err := store.TransactDecision(ctx, func(tx MutationTransaction) error {
		var err error
		released, err = expireSources(ctx, tx, now)

		return err
	})
	if err != nil {
		return nil, err
	}

	return released, nil
}

// expireSources reconciles all decisions affected by elapsed sources in the same transaction.
func expireSources(
	ctx context.Context,
	tx MutationTransaction,
	now time.Time,
) ([]model.Decision, error) {
	ips, err := tx.ExpiredSourceIPs(ctx, now)
	if err != nil {
		return nil, err
	}

	if len(ips) == 0 {
		return nil, nil
	}

	if err := tx.DeleteExpiredSources(ctx, now); err != nil {
		return nil, err
	}

	var released []model.Decision
	for _, ip := range ips {
		decision, changed, err := ReconcileDecisionWithCause(ctx, tx, ip, now, model.ChangeExpiry)
		if err != nil {
			return nil, err
		}

		// Expiring one source is not a release while another active source still requires the ban.
		if changed && decision.State == model.DecisionUnbanned {
			released = append(released, decision)
		}
	}

	return released, nil
}

// ExpiryService reconciles persisted source expirations.
type ExpiryService struct {
	// store runs expiry operations within a single transaction.
	store Writer
}

// NewExpiryService constructs the application expiry workflow.
func NewExpiryService(store Writer) (*ExpiryService, error) {
	if store == nil {
		return nil, errors.New("expiry store is required")
	}

	return &ExpiryService{store: store}, nil
}

// Expire reconciles all elapsed sources in one transaction.
func (s *ExpiryService) Expire(ctx context.Context, now time.Time) ([]model.Decision, error) {
	return ExpireSources(ctx, s.store, now)
}

// ApplyAutomaticBan extends destination-specific automatic sources and reconciles their decision atomically.
func ApplyAutomaticBan(
	ctx context.Context,
	tx Transaction,
	ip string,
	now time.Time,
	requested map[string]time.Duration,
) (model.Decision, bool, error) {
	if len(requested) == 0 {
		return model.Decision{}, false, ErrNoDestinations
	}

	if err := ReconcileElapsed(ctx, tx, ip, now); err != nil {
		return model.Decision{}, false, err
	}

	for _, destination := range slices.Sorted(maps.Keys(requested)) {
		if err := ExtendSource(ctx, tx, ip, model.Source{
			Kind:        model.SourceAutomatic,
			Destination: destination,
			ExpiresAt:   now.Add(requested[destination]),
		}); err != nil {
			return model.Decision{}, false, err
		}
	}

	return ReconcileDecisionWithCause(ctx, tx, ip, now, model.ChangeAutomatic)
}

// releaseDestinations validates the requested scope and returns the effective destinations in stable order.
func releaseDestinations(ctx context.Context, tx MutationTransaction, ip string, targets []string) ([]string, error) {
	destinations, err := tx.DestinationDecisions(ctx, ip)
	if err != nil {
		return nil, err
	}

	// A nil scope releases every active destination.
	var released []string
	for name, decision := range destinations {
		if decision.State != model.DecisionBanned {
			continue
		}

		if targets != nil && !slices.Contains(targets, name) {
			continue
		}

		released = append(released, name)
	}

	if len(released) == 0 {
		return nil, ErrNotFound
	}

	// Reject partial releases when a requested destination is missing, inactive or duplicated.
	if targets != nil && len(released) != len(targets) {
		return nil, ErrNotFound
	}

	slices.Sort(released)
	return released, nil
}

// activeReleaseDecision loads the decision and rejects releases without an active ban.
func activeReleaseDecision(ctx context.Context, tx MutationTransaction, id string, now time.Time) (model.Decision, error) {
	current, err := tx.DecisionByID(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return model.Decision{}, ErrNotFound
	}

	if err != nil {
		return model.Decision{}, err
	}

	if current.State != model.DecisionBanned || !current.ExpiresAt.After(now) {
		return model.Decision{}, ErrNotFound
	}

	return current, nil
}
