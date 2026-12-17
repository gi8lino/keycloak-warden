package detection

import (
	"context"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/events"
)

// Evaluation describes one rule's count for the current event.
type Evaluation struct {
	// Rule identifies the evaluated policy.
	Rule string
	// Count is the matching observation count.
	Count int
	// Threshold is the configured minimum.
	Threshold int
}

// Counter counts observations using explicit selection criteria.
type Counter interface {
	// CountMatches counts retained observations satisfying the supplied criteria.
	CountMatches(context.Context, MatchQuery) (int, error)
}

// Crossed reports whether a qualifying event crossed the threshold. Threshold-one
// rules record each matching event, making them suitable for audit monitoring.
func Crossed(ctx context.Context, counter Counter, rule Rule, query MatchQuery, id string) (bool, error) {
	if rule.Aggregation.Threshold == 1 {
		return true, nil
	}

	// Compare against the count before the triggering event, including distinct counts.
	query.ExcludeEventID = id
	previous, err := counter.CountMatches(ctx, query)

	return previous < rule.Aggregation.Threshold, err
}

// Result separates a rule's diagnostic counts from its threshold and destination outcomes.
type Result struct {
	// Counts summarizes the largest count across independently evaluated destinations.
	Counts Evaluation
	// Triggered reports whether any destination reached the configured threshold.
	Triggered bool
	// Crossed reports whether this event created a new threshold crossing.
	Crossed bool
	// CrossingCount is the largest count among destinations crossing their threshold.
	CrossingCount int
	// Destinations contains the enforcement destinations eligible for a ban or renewal.
	Destinations []string
}

// Evaluate counts a matching event independently for each enforcement destination.
// Monitoring rules use a single unscoped count and never select enforcement destinations.
func (r Rule) Evaluate(ctx context.Context, counter Counter, event events.Envelope, now time.Time) (Result, error) {
	result := Result{Counts: Evaluation{
		Rule:      r.Name,
		Threshold: r.Aggregation.Threshold,
	}}
	query := r.Query(event, now)
	destinations := r.Actions.Ban.Destinations
	if len(destinations) == 0 {
		destinations = []string{""}
	}

	for _, destination := range destinations {
		query.Destination = destination

		count, err := counter.CountMatches(ctx, query)
		if err != nil {
			return Result{}, err
		}

		result.Counts.Count = max(result.Counts.Count, count)
		if !r.Triggered(count) {
			continue
		}

		crossed, err := Crossed(ctx, counter, r, query, event.ID)
		if err != nil {
			return Result{}, err
		}

		result.Triggered = true
		if crossed {
			result.Crossed = true
			result.CrossingCount = max(result.CrossingCount, count)
		}
		if destination != "" {
			result.Destinations = append(result.Destinations, destination)
		}
	}

	return result, nil
}
