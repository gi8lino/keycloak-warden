package rules

import (
	"cmp"
	"errors"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestList(t *testing.T) {
	t.Parallel()

	t.Run("writes a sorted catalog with readable durations", func(t *testing.T) {
		t.Parallel()

		var summaries []Summary
		require.NoError(t, List(func(value any) error {
			var ok bool
			summaries, ok = value.([]Summary)
			require.True(t, ok)
			return nil
		}))

		require.NotEmpty(t, summaries)
		assert.True(t, slices.IsSortedFunc(summaries, func(a, b Summary) int {
			return cmp.Compare(a.Name, b.Name)
		}))
		assert.Contains(t, summaries, Summary{
			Name:      "builtin.brute-force",
			Kind:      "user",
			Threshold: 5,
			Window:    "1m0s",
			Ban:       "0s",
		})
	})

	t.Run("propagates output failures", func(t *testing.T) {
		t.Parallel()

		failure := errors.New("output unavailable")
		require.ErrorIs(t, List(func(any) error { return failure }), failure)
	})
}

func TestInspect(t *testing.T) {
	t.Parallel()

	t.Run("preserves administrative selectors and omits absent ban", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, Inspect("builtin.role-changes", func(value any) error {
			item, ok := value.(definition)
			require.True(t, ok)
			assert.Equal(t, "admin", item.Selector.Kind)
			assert.True(t, item.Selector.SuccessOnly)
			assert.Contains(t, item.Selector.Resources, "GROUP_MEMBERSHIP")
			assert.Contains(t, item.Selector.Operations, "UPDATE")
			assert.Equal(t, "realm", item.Aggregation.GroupBy)
			assert.Equal(t, "1m0s", item.Aggregation.Window)
			assert.Nil(t, item.Actions.Ban)
			return nil
		}))
	})

	t.Run("unknown rule never writes output", func(t *testing.T) {
		t.Parallel()

		called := false
		err := Inspect("builtin.unknown", func(any) error {
			called = true
			return nil
		})

		require.ErrorContains(t, err, "unknown built-in rule")
		assert.False(t, called)
	})

	t.Run("propagates output failures", func(t *testing.T) {
		t.Parallel()

		failure := errors.New("output unavailable")
		require.ErrorIs(t, Inspect("builtin.brute-force", func(any) error { return failure }), failure)
	})
}
