package model

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"
)

// assertDecisionJSONState verifies that each state round trips without legacy fields.
func assertDecisionJSONState(t *testing.T, state DecisionState) {
	t.Helper()

	encoded, err := json.Marshal(Decision{
		ID:    "stable",
		State: state,
	})
	require.NoError(t, err)
	assert.Contains(t, string(encoded), `"state":"`+string(state)+`"`)
	assert.NotContains(t, string(encoded), `"active"`)
	assert.NotContains(t, string(encoded), `"failures"`)

	var decoded Decision
	require.NoError(t, json.Unmarshal(encoded, &decoded))
	assert.Equal(t, state, decoded.State)
}

func TestDecisionJSONState(t *testing.T) {
	t.Parallel()

	t.Run("banned", func(t *testing.T) {
		t.Parallel()

		assertDecisionJSONState(t, DecisionBanned)
	})

	t.Run("unbanned", func(t *testing.T) {
		t.Parallel()

		assertDecisionJSONState(t, DecisionUnbanned)
	})
}

func TestDecisionStateSerialization(t *testing.T) {
	t.Parallel()

	t.Run("banned JSON", func(t *testing.T) {
		t.Parallel()

		encoded, err := json.Marshal(Decision{State: DecisionBanned})
		require.NoError(t, err)
		assert.Contains(t, string(encoded), `"state":"banned"`)

		var decoded Decision
		require.NoError(t, json.Unmarshal(encoded, &decoded))
		assert.Equal(t, DecisionBanned, decoded.State)
	})

	t.Run("unbanned JSON", func(t *testing.T) {
		t.Parallel()

		encoded, err := json.Marshal(Decision{State: DecisionUnbanned})
		require.NoError(t, err)
		assert.Contains(t, string(encoded), `"state":"unbanned"`)

		var decoded Decision
		require.NoError(t, json.Unmarshal(encoded, &decoded))
		assert.Equal(t, DecisionUnbanned, decoded.State)
	})

	t.Run("banned YAML", func(t *testing.T) {
		t.Parallel()

		encoded, err := yaml.Marshal(Decision{State: DecisionBanned})
		require.NoError(t, err)
		assert.Contains(t, string(encoded), "state: banned")

		var decoded Decision
		require.NoError(t, yaml.Unmarshal(encoded, &decoded))
		assert.Equal(t, DecisionBanned, decoded.State)
	})

	t.Run("unbanned YAML", func(t *testing.T) {
		t.Parallel()

		encoded, err := yaml.Marshal(Decision{State: DecisionUnbanned})
		require.NoError(t, err)
		assert.Contains(t, string(encoded), "state: unbanned")

		var decoded Decision
		require.NoError(t, yaml.Unmarshal(encoded, &decoded))
		assert.Equal(t, DecisionUnbanned, decoded.State)
	})
}
