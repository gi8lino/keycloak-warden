package rules

import (
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gi8lino/keycloak-warden/internal/application/detection"
)

func TestBuiltinCatalog(t *testing.T) {
	t.Parallel()

	t.Run("every embedded definition is valid", func(t *testing.T) {
		t.Parallel()

		names, err := Names()
		require.NoError(t, err)
		require.NotEmpty(t, names)
		assert.True(t, slices.IsSorted(names))
		assert.Contains(t, names, "builtin.brute-force")
		assert.Contains(t, names, "builtin.password-spraying")
		assert.Contains(t, names, "builtin.distributed-attack")
		assert.Contains(t, names, "builtin.credential-changes")
		assert.Contains(t, names, "builtin.client-auth-failures")
		assert.Contains(t, names, "builtin.idp-error-spike")
		assert.Contains(t, names, "builtin.realm-source-spike")
		assert.Contains(t, names, "builtin.realm-account-spike")
		assert.Contains(t, names, "builtin.role-changes")
		assert.Contains(t, names, "builtin.auth-config-changes")
		assert.Contains(t, names, "builtin.admin-activity-burst")

		// A catalog-wide invariant covers future definitions without a hardcoded test table.
		for _, name := range names {
			rule, err := Load(name)
			require.NoError(t, err, name)
			assert.Equal(t, name, rule.Name)
			assert.NoError(t, rule.Validate())
			assert.Empty(t, rule.Actions.Notify, name)
			if name != "builtin.brute-force" {
				assert.Zero(t, rule.Actions.Ban, name)
			}
		}
	})

	t.Run("brute force defaults match the documented policy", func(t *testing.T) {
		t.Parallel()

		rule, err := Load("builtin.brute-force")
		require.NoError(t, err)
		assert.Equal(t, "user", rule.Selector.Kind)
		assert.Equal(t, []string{"LOGIN_ERROR"}, rule.Selector.Events)
		assert.Equal(t, detection.GroupIP, rule.Aggregation.GroupBy)
		assert.Equal(t, 5, rule.Aggregation.Threshold)
		assert.Equal(t, time.Minute, rule.Aggregation.Window)
		assert.Equal(t, 15*time.Minute, rule.Actions.Ban)
	})

	t.Run("loads independent rule instances", func(t *testing.T) {
		t.Parallel()

		first, err := Load("builtin.brute-force")
		require.NoError(t, err)
		first.Selector.Events[0] = "LOGIN"
		first.Aggregation.Threshold = 100

		second, err := Load("builtin.brute-force")
		require.NoError(t, err)
		assert.Equal(t, []string{"LOGIN_ERROR"}, second.Selector.Events)
		assert.Equal(t, 5, second.Aggregation.Threshold)
	})

	t.Run("rejects unknown names", func(t *testing.T) {
		t.Parallel()

		_, err := Load("builtin.unknown")
		require.ErrorContains(t, err, "unknown built-in rule")
	})

	t.Run("rejects unqualified names", func(t *testing.T) {
		t.Parallel()

		_, err := Load("brute-force")
		require.ErrorContains(t, err, "unknown built-in rule")
	})

	t.Run("rejects paths", func(t *testing.T) {
		t.Parallel()

		_, err := Load("builtin.../brute-force")
		require.ErrorContains(t, err, "unknown built-in rule")
	})
}

func TestDecodeBuiltin(t *testing.T) {
	t.Parallel()

	t.Run("rejects unknown fields", func(t *testing.T) {
		t.Parallel()

		_, err := decodeBuiltin("builtin.test", []byte("enabled: true\n"))
		require.ErrorContains(t, err, "decode built-in rule")
	})

	t.Run("rejects multiple documents", func(t *testing.T) {
		t.Parallel()

		_, err := decodeBuiltin("builtin.test", []byte("selector: {}\n---\nselector: {}\n"))
		require.ErrorContains(t, err, "expected one YAML document")
	})

	t.Run("rejects invalid detection policy", func(t *testing.T) {
		t.Parallel()

		_, err := decodeBuiltin("builtin.test", []byte("selector: {}\n"))
		require.ErrorContains(t, err, "threshold must be positive")
	})
}

func TestIsBuiltin(t *testing.T) {
	t.Parallel()

	t.Run("recognizes a built-in name", func(t *testing.T) {
		t.Parallel()

		assert.True(t, IsBuiltin("builtin.brute-force"))
	})

	t.Run("reserves unknown built-in names", func(t *testing.T) {
		t.Parallel()

		assert.True(t, IsBuiltin("builtin.unknown"))
	})

	t.Run("does not reserve custom names", func(t *testing.T) {
		t.Parallel()

		assert.False(t, IsBuiltin("brute-force"))
		assert.False(t, IsBuiltin("custom.builtin.brute-force"))
	})
}
