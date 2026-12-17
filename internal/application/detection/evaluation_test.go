package detection

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/events"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countFunc adapts a test callback to the observation counter interface.
type countFunc func(context.Context, MatchQuery) (int, error)

// CountMatches delegates observation counting to the configured test function.
func (f countFunc) CountMatches(ctx context.Context, query MatchQuery) (int, error) {
	return f(ctx, query)
}

func TestCrossed(t *testing.T) {
	t.Parallel()

	t.Run("records each threshold one event", func(t *testing.T) {
		t.Parallel()

		rule := Rule{Aggregation: Aggregation{Threshold: 1}}
		crossed, err := Crossed(t.Context(), nil, rule, MatchQuery{}, "event")
		require.NoError(t, err)
		assert.True(t, crossed)
	})

	t.Run("excludes triggering event from previous count", func(t *testing.T) {
		t.Parallel()

		rule := Rule{Aggregation: Aggregation{Threshold: 5}}
		counter := countFunc(func(_ context.Context, query MatchQuery) (int, error) {
			assert.Equal(t, "event", query.ExcludeEventID)

			return 4, nil
		})
		crossed, err := Crossed(t.Context(), counter, rule, MatchQuery{}, "event")
		require.NoError(t, err)
		assert.True(t, crossed)
	})

	t.Run("does not repeat a threshold occurrence", func(t *testing.T) {
		t.Parallel()

		rule := Rule{Aggregation: Aggregation{Threshold: 5}}
		counter := countFunc(func(context.Context, MatchQuery) (int, error) {
			return 5, nil
		})
		crossed, err := Crossed(t.Context(), counter, rule, MatchQuery{}, "event")
		require.NoError(t, err)
		assert.False(t, crossed)
	})
}

func TestEvaluate(t *testing.T) {
	t.Parallel()
	t.Run("scoped counts distinguish crossings from renewals", func(t *testing.T) {
		t.Parallel()
		rule := Rule{
			Name:        "scoped",
			Aggregation: Aggregation{Threshold: 3},
			Actions:     Actions{Ban: BanAction{Destinations: []string{"crossing", "renewal", "below"}}},
		}
		counter := countFunc(func(_ context.Context, q MatchQuery) (int, error) {
			switch q.Destination {
			case "crossing":
				if q.ExcludeEventID != "" {
					return 2, nil
				}
				return 3, nil
			case "renewal":
				if q.ExcludeEventID != "" {
					return 7, nil
				}
				return 8, nil
			default:
				assert.Empty(t, q.ExcludeEventID)
				return 1, nil
			}
		})

		result, err := rule.Evaluate(t.Context(), counter, events.Envelope{ID: "event"}, time.Now())
		require.NoError(t, err)
		assert.Equal(t, Evaluation{
			Rule:      "scoped",
			Count:     8,
			Threshold: 3,
		}, result.Counts)
		assert.True(t, result.Triggered)
		assert.True(t, result.Crossed)
		assert.Equal(t, 3, result.CrossingCount)
		assert.Equal(t, []string{"crossing", "renewal"}, result.Destinations)
	})
	t.Run("monitoring rules never select enforcement destinations", func(t *testing.T) {
		t.Parallel()
		rule := Rule{
			Name:        "audit",
			Aggregation: Aggregation{Threshold: 1},
		}
		calls := 0
		counter := countFunc(func(_ context.Context, q MatchQuery) (int, error) {
			calls++
			assert.Empty(t, q.Destination)
			return 1, nil
		})
		result, err := rule.Evaluate(t.Context(), counter, events.Envelope{ID: "event"}, time.Now())
		require.NoError(t, err)
		assert.True(t, result.Crossed)
		assert.Empty(t, result.Destinations)
		assert.Equal(t, 1, calls)
	})
	t.Run("failed previous count returns no partial result", func(t *testing.T) {
		t.Parallel()
		failure := errors.New("unavailable")
		counter := countFunc(func(_ context.Context, q MatchQuery) (int, error) {
			if q.ExcludeEventID != "" {
				return 0, failure
			}
			return 3, nil
		})
		rule := Rule{Aggregation: Aggregation{Threshold: 3}}
		result, err := rule.Evaluate(t.Context(), counter, events.Envelope{ID: "event"}, time.Now())
		require.ErrorIs(t, err, failure)
		assert.Empty(t, result)
	})
}
