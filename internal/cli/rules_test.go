package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gi8lino/keycloak-warden/internal/command/rules"
)

func TestRulesCommands(t *testing.T) {
	t.Parallel()

	t.Run("lists built-in rules locally in JSON", func(t *testing.T) {
		t.Parallel()

		var stdout bytes.Buffer
		require.NoError(t, Run(t.Context(), []string{"rules", "list", "-o", "json"}, "test", &stdout, io.Discard))

		var items []rules.Summary
		require.NoError(t, json.Unmarshal(stdout.Bytes(), &items))
		require.NotEmpty(t, items)
		assert.Contains(t, items, rules.Summary{
			Name:      "builtin.brute-force",
			Kind:      "user",
			Threshold: 5,
			Window:    "1m0s",
			Ban:       "15m0s",
		})
	})

	t.Run("inspects a built-in rule with readable durations", func(t *testing.T) {
		t.Parallel()

		var stdout bytes.Buffer
		require.NoError(t, Run(t.Context(), []string{"rules", "inspect", "builtin.brute-force", "-o", "json"}, "test", &stdout, io.Discard))
		assert.JSONEq(t, `{"selector":{"kind":"user","events":["LOGIN_ERROR"]},"aggregation":{"group-by":"ip","threshold":5,"window":"1m0s"},"actions":{"ban":"15m0s"}}`, stdout.String())
	})

	t.Run("inspects a rule in default YAML output", func(t *testing.T) {
		t.Parallel()

		var stdout bytes.Buffer
		require.NoError(t, Run(t.Context(), []string{"rules", "inspect", "builtin.brute-force"}, "test", &stdout, io.Discard))
		assert.Contains(t, stdout.String(), "selector:")
		assert.Contains(t, stdout.String(), "threshold: 5")
		assert.Contains(t, stdout.String(), "ban: 15m0s")
	})

	t.Run("rejects an unknown name", func(t *testing.T) {
		t.Parallel()

		err := Run(t.Context(), []string{"rules", "inspect", "builtin.unknown"}, "test", io.Discard, io.Discard)
		require.ErrorContains(t, err, "unknown built-in rule")
	})

	t.Run("requires an inspect argument", func(t *testing.T) {
		t.Parallel()

		err := Run(t.Context(), []string{"rules", "inspect"}, "test", io.Discard, io.Discard)
		require.ErrorContains(t, err, "positional")
	})

	t.Run("rejects extra inspect arguments", func(t *testing.T) {
		t.Parallel()

		err := Run(t.Context(), []string{"rules", "inspect", "builtin.brute-force", "builtin.role-changes"}, "test", io.Discard, io.Discard)
		require.ErrorContains(t, err, "positional")
	})

	t.Run("rejects list arguments", func(t *testing.T) {
		t.Parallel()

		err := Run(t.Context(), []string{"rules", "list", "unexpected"}, "test", io.Discard, io.Discard)
		require.ErrorContains(t, err, "accepts no positional arguments")
	})

	t.Run("honors quiet output", func(t *testing.T) {
		t.Parallel()

		var stdout bytes.Buffer
		require.NoError(t, Run(t.Context(), []string{"rules", "list", "-q"}, "test", &stdout, io.Discard))
		assert.Empty(t, stdout.String())
	})
}
