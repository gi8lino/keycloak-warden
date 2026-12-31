// Package ingestion validates source events and applies detection decisions atomically.
package ingestion

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/application/detection"
	"github.com/gi8lino/keycloak-warden/internal/application/events"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// Transaction provides atomic, storage-independent observation operations.
type Transaction interface {
	// RecordEvent deduplicates a normalized envelope and reports whether it was new.
	RecordEvent(context.Context, events.Envelope, time.Time, bool) (bool, error)
	// CountMatches returns observations matching a rule within its window.
	CountMatches(context.Context, detection.MatchQuery) (int, error)
	// RecordIncident stores a named threshold hit.
	RecordIncident(context.Context, model.Incident) (string, error)
	// Ban policy reads and writes share this observation transaction.
	bans.Transaction
}

// Repository executes an application operation within one atomic transaction.
type Repository interface {
	// TransactObservation atomically records an event and any resulting incidents or decision.
	TransactObservation(context.Context, func(Transaction) error) error
}

// Service coordinates event validation, detection, and durable decisions.
type Service struct {
	// repository provides transactional persistence for this application service.
	repository Repository
	// rules contains the validated detection policies.
	rules []detection.Rule
	// policy controls enforcement admission.
	policy bans.Policy
}

// New constructs ingestion with validated named detection rules.
func New(
	repository Repository,
	rules []detection.Rule,
	policy bans.Policy,
) (*Service, error) {
	if repository == nil {
		return nil, errors.New("ingestion repository is required")
	}

	if err := detection.ValidateRules(rules); err != nil {
		return nil, err
	}

	rules = slices.Clone(rules)
	// Clone nested slices so caller mutations cannot change the live rule set.
	for i := range rules {
		rules[i].Selector.Events = slices.Clone(rules[i].Selector.Events)
		rules[i].Selector.Operations = slices.Clone(rules[i].Selector.Operations)
		rules[i].Selector.Resources = slices.Clone(rules[i].Selector.Resources)
		rules[i].Actions.Notify = slices.Clone(rules[i].Actions.Notify)
		rules[i].Actions.Ban.Destinations = slices.Clone(rules[i].Actions.Ban.Destinations)
	}

	slices.SortFunc(rules, func(a, b detection.Rule) int { return strings.Compare(a.Name, b.Name) })

	return &Service{
		repository: repository,
		rules:      rules,
		policy:     policy,
	}, nil
}

// Process validates an envelope and returns the committed detection outcome.
func (s *Service) Process(
	ctx context.Context,
	envelope events.Envelope,
	clock func() time.Time,
) (Result, error) {
	event, err := events.Normalize(envelope)
	if err != nil {
		return Result{}, err
	}

	result := Result{
		Outcome: OutcomeIgnored,
		IP:      event.Address(),
	}

	matching := make([]detection.Rule, 0, len(s.rules))
	protected := s.policy.Protection.Contains(event.IPAddress())
	excluded := false

	for _, rule := range s.rules {
		if !rule.Matches(event) {
			continue
		}

		// Exclude the whole ban rule; independent monitoring rules can still match.
		if rule.Actions.Ban.Duration > 0 && protected {
			excluded = true
			continue
		}

		matching = append(matching, rule)
	}

	if len(matching) == 0 {
		switch {
		case excluded:
			result.Outcome = OutcomeProtected
		case s.missingIP(event):
			result.Reason = "missing_ip"
		default:
			result.Reason = "unsupported_event_type"
		}

		return result, nil
	}

	// Sample the processing clock inside the transaction, after acquiring the write connection.
	err = s.repository.TransactObservation(ctx, func(tx Transaction) error {
		var processErr error
		result, processErr = s.processMatches(ctx, tx, event, matching, clock(), !protected)

		return processErr
	})
	if err != nil {
		return Result{}, err
	}

	return result, nil
}

// missingIP reports whether an otherwise matching rule requires a missing IP.
func (s *Service) missingIP(event events.Envelope) bool {
	if event.IPAddress().IsValid() {
		return false
	}

	for _, rule := range s.rules {
		if rule.Aggregation.RequiresIP() && rule.Selector.Matches(event) {
			return true
		}
	}

	return false
}

// processMatches evaluates every matching rule and reconciles at most one ban.
func (s *Service) processMatches(
	ctx context.Context,
	tx Transaction,
	event events.Envelope,
	rules []detection.Rule,
	now time.Time,
	banEligible bool,
) (Result, error) {
	result := Result{
		IP:      event.Address(),
		Outcome: OutcomeBelowThreshold,
	}

	inserted, err := tx.RecordEvent(ctx, event, now, banEligible)
	if err != nil {
		return Result{}, err
	}

	if !inserted {
		result.Outcome = OutcomeDuplicate
		return result, nil
	}

	requested, notificationDestinations, err := s.evaluateRules(ctx, tx, event, rules, now, &result)
	if err != nil {
		return Result{}, err
	}

	var effective *model.Decision
	if len(requested) > 0 {
		effective, err = s.applyBan(ctx, tx, &result, now, requested)
		if err != nil {
			return Result{}, err
		}
	}

	if err := persistIncidents(ctx, tx, &result, now, requested, notificationDestinations, effective); err != nil {
		return Result{}, err
	}

	return result, nil
}

// evaluateRules collects diagnostics, threshold crossings and the longest request per destination.
func (s *Service) evaluateRules(
	ctx context.Context,
	tx Transaction,
	event events.Envelope,
	rules []detection.Rule,
	now time.Time,
	result *Result,
) (map[string]time.Duration, map[string][]string, error) {
	requested := make(map[string]time.Duration)
	notificationDestinations := make(map[string][]string)

	for _, rule := range rules {
		evaluation, err := rule.Evaluate(ctx, tx, event, now)
		if err != nil {
			return nil, nil, err
		}

		result.Evaluations = append(result.Evaluations, evaluation.Counts)
		if !evaluation.Triggered {
			continue
		}

		for _, destination := range evaluation.Destinations {
			requested[destination] = max(requested[destination], rule.Actions.Ban.Duration)
		}
		if result.Outcome == OutcomeBelowThreshold {
			result.Outcome = OutcomeThresholdMet
		}
		if !evaluation.Crossed {
			continue
		}

		result.Outcome = OutcomeIncident
		incident := newIncident(rule, event, now, evaluation.CrossingCount, s.policy.ObserveOnly)
		incident.BanDestinations = evaluation.Destinations
		result.Incidents = append(result.Incidents, incident)
		if len(rule.Actions.Notify) > 0 {
			notificationDestinations[rule.Name] = rule.Actions.Notify
		}
	}

	return requested, notificationDestinations, nil
}

// persistIncidents records each crossing and subscribes its recipients to effective timed releases.
func persistIncidents(
	ctx context.Context,
	tx Transaction,
	result *Result,
	now time.Time,
	requested map[string]time.Duration,
	notificationDestinations map[string][]string,
	effective *model.Decision,
) error {
	for i := range result.Incidents {
		incident := &result.Incidents[i]
		attachBanOutcome(incident, now, requested, effective)
		recipients := notificationDestinations[incident.Rule]

		id, err := tx.RecordIncident(ctx, *incident)
		if err != nil {
			return err
		}

		incident.ID = id

		if len(recipients) > 0 {
			if err := tx.EnqueueNotification(ctx, model.Notification{
				ID:       incident.ID,
				Kind:     model.NotificationIncident,
				At:       incident.At,
				Incident: incident,
			}, recipients); err != nil {
				return err
			}
		}

		if effective != nil && incident.BanUntil != nil {
			if err := tx.RememberExpiryRecipients(ctx, result.IP, incident.BanDestinations, recipients); err != nil {
				return err
			}
		}
	}

	return nil
}

// attachBanOutcome associates a ban incident with its combined request and resulting decision.
func attachBanOutcome(incident *model.Incident, now time.Time, requested map[string]time.Duration, effective *model.Decision) {
	if incident.BanUntil == nil || len(requested) == 0 {
		return
	}

	var duration time.Duration
	for _, destination := range incident.BanDestinations {
		duration = max(duration, requested[destination])
	}
	incident.EffectiveBanUntil = new(now.Add(duration).UTC())

	if effective != nil {
		incident.DecisionID = effective.ID
		incident.DecisionRevision = effective.Revision
	}
}

// applyBan delegates source mutation to the ban application layer and records the ingestion outcome.
func (s *Service) applyBan(
	ctx context.Context,
	tx Transaction,
	result *Result,
	now time.Time,
	requested map[string]time.Duration,
) (*model.Decision, error) {
	if s.policy.ObserveOnly {
		result.Outcome = OutcomeObserved
		return nil, nil
	}

	decision, changed, err := bans.ApplyAutomaticBan(ctx, tx, result.IP, now, requested)
	if err != nil {
		return nil, err
	}

	if !changed {
		result.Outcome = OutcomeUnchanged
		return &decision, nil
	}

	result.Outcome = OutcomeUpdated
	result.Decision = &decision

	return &decision, nil
}

// newIncident snapshots a named rule hit without storing arbitrary event details.
func newIncident(
	rule detection.Rule,
	event events.Envelope,
	now time.Time,
	count int,
	observeOnly bool,
) model.Incident {
	query := rule.Query(event, now)

	incident := model.Incident{
		Rule:          rule.Name,
		GroupBy:       query.GroupBy,
		GroupKey:      query.Key,
		IdentityRealm: query.IdentityRealm,
		Distinct:      query.Distinct,
		Window:        rule.Aggregation.Window.String(),
		Source:        event.Source,
		EventID:       event.ID,
		EventKind:     event.Kind,
		EventType:     event.EventType(),
		RealmID:       event.RealmID(),
		ActorRealmID:  event.ActorRealmID(),
		UserID:        event.UserID(),
		ClientID:      event.ClientID(),
		IP:            event.Address(),
		Error:         event.ErrorCode(),
		OperationType: event.OperationType(),
		ResourceType:  event.ResourceType(),
		ResourcePath:  event.ResourcePath(),
		EventAt:       event.Timestamp,
		At:            now,
		Count:         count,
		Threshold:     rule.Aggregation.Threshold,
		ObserveOnly:   observeOnly && rule.Actions.Ban.Duration > 0,
	}

	if rule.Actions.Ban.Duration > 0 {
		expiry := now.Add(rule.Actions.Ban.Duration).UTC()
		incident.BanUntil = &expiry
		incident.BanDestinations = slices.Clone(rule.Actions.Ban.Destinations)
	}

	return incident
}
