package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveRules(t *testing.T) {
	t.Parallel()

	t.Run("enables built-in defaults", func(t *testing.T) {
		t.Parallel()

		cfg, err := Load(writeConfig(t, `rules:
  builtin.brute-force:
    enabled: true
`))
		require.NoError(t, err)
		require.NoError(t, cfg.Validate())
		require.Len(t, cfg.Rules, 1)
		rule := cfg.Rules["builtin.brute-force"]
		assert.Equal(t, "builtin.brute-force", rule.Name)
		assert.Equal(t, []string{"LOGIN_ERROR"}, rule.Selector.Events)
		assert.Equal(t, 5, rule.Aggregation.Threshold)
		assert.Equal(t, time.Minute, cfg.ObservationWindow())
		assert.Zero(t, rule.Actions.Ban.Duration)
		assert.False(t, cfg.Rules.RequiresEnforcement())
	})

	t.Run("overrides threshold window and actions", func(t *testing.T) {
		t.Parallel()

		cfg, err := Load(writeConfig(t, `rules:
  builtin.brute-force:
    enabled: true
    aggregation:
      threshold: 10
      window: 2m
    actions:
      ban:
        duration: 30m
        destinations: [edge]
      notify: [security]
destinations:
  cloudflare:
    edge:
      zone-id: env:ZONE
      api-token: env:TOKEN
  webhook:
    security:
      url: https://example.org
`))
		require.NoError(t, err)
		require.NoError(t, cfg.Validate())
		rule := cfg.Rules["builtin.brute-force"]
		assert.Equal(t, 10, rule.Aggregation.Threshold)
		assert.Equal(t, 2*time.Minute, cfg.ObservationWindow())
		assert.Equal(t, 30*time.Minute, rule.Actions.Ban.Duration)
		assert.Equal(t, []string{"security"}, rule.Actions.Notify)
		assert.Equal(t, []string{"LOGIN_ERROR"}, rule.Selector.Events)
	})

	t.Run("explicit empty ban remains monitoring only", func(t *testing.T) {
		t.Parallel()

		cfg, err := Load(writeConfig(t, `rules:
  builtin.brute-force:
    enabled: true
    actions:
      ban: {}
      notify: []
`))
		require.NoError(t, err)
		require.NoError(t, cfg.Validate())
		assert.False(t, cfg.Rules.RequiresEnforcement())
		assert.Empty(t, cfg.Rules["builtin.brute-force"].Actions.Notify)
	})

	t.Run("omitted enabled disables built-ins", func(t *testing.T) {
		t.Parallel()

		cfg, err := Load(writeConfig(t, "rules:\n  builtin.brute-force: {}\n"))
		require.NoError(t, err)
		assert.Empty(t, cfg.Rules)
		require.ErrorContains(t, cfg.Validate(), "configure between one and 64 rules")
	})

	t.Run("filters disabled rules and retains custom rules by default", func(t *testing.T) {
		t.Parallel()

		cfg, err := Load(writeConfig(t, `rules:
  builtin.brute-force:
    enabled: false
    actions:
      notify: [unconfigured]
  disabled-custom:
    enabled: false
  custom:
    selector:
      kind: user
      events: [LOGIN_ERROR]
    aggregation:
      group-by: ip
      threshold: 3
      window: 3m
  builtin.password-spraying:
    enabled: true
`))
		require.NoError(t, err)
		require.NoError(t, cfg.Validate())
		require.Len(t, cfg.Rules, 2)
		assert.Contains(t, cfg.Rules, "custom")
		assert.Contains(t, cfg.Rules, "builtin.password-spraying")
		assert.False(t, cfg.Rules.RequiresEnforcement())
		assert.Equal(t, 5*time.Minute, cfg.ObservationWindow())
	})

	t.Run("rejects unknown built-ins even when disabled", func(t *testing.T) {
		t.Parallel()

		_, err := Load(writeConfig(t, "rules:\n  builtin.unknown:\n    enabled: false\n"))
		require.ErrorContains(t, err, "unknown built-in rule")
	})

	t.Run("rejects selector overrides", func(t *testing.T) {
		t.Parallel()

		_, err := Load(writeConfig(t, "rules:\n  builtin.brute-force:\n    enabled: true\n    selector:\n      events: [LOGIN]\n"))
		require.ErrorContains(t, err, "cannot be overridden")
	})

	t.Run("rejects grouping overrides", func(t *testing.T) {
		t.Parallel()

		_, err := Load(writeConfig(t, "rules:\n  builtin.brute-force:\n    enabled: true\n    aggregation:\n      group-by: realm\n"))
		require.ErrorContains(t, err, "cannot be overridden")
	})

	t.Run("rejects explicit empty distinct override", func(t *testing.T) {
		t.Parallel()

		_, err := Load(writeConfig(t, "rules:\n  builtin.password-spraying:\n    enabled: true\n    aggregation:\n      distinct: ''\n"))
		require.ErrorContains(t, err, "cannot be overridden")
	})

	t.Run("validates explicit zero threshold rather than inheriting", func(t *testing.T) {
		t.Parallel()

		cfg, err := Load(writeConfig(t, "rules:\n  builtin.brute-force:\n    enabled: true\n    aggregation:\n      threshold: 0\n"))
		require.NoError(t, err)
		require.ErrorContains(t, cfg.Validate(), "threshold must be positive")
	})

	t.Run("validates explicit zero window rather than inheriting", func(t *testing.T) {
		t.Parallel()

		cfg, err := Load(writeConfig(t, "rules:\n  builtin.brute-force:\n    enabled: true\n    aggregation:\n      window: 0s\n"))
		require.NoError(t, err)
		require.ErrorContains(t, cfg.Validate(), "window must be")
	})

	t.Run("cannot add a ban to a realm-scoped rule", func(t *testing.T) {
		t.Parallel()

		cfg, err := Load(writeConfig(t, "rules:\n  builtin.role-changes:\n    enabled: true\n    actions:\n      ban:\n        duration: 15m\n        destinations: [ops]\n"))
		require.NoError(t, err)
		require.ErrorContains(t, cfg.Validate(), "ban actions require group-by: ip")
	})

	t.Run("validates enabled notification references", func(t *testing.T) {
		t.Parallel()

		cfg, err := Load(writeConfig(t, "rules:\n  builtin.brute-force:\n    enabled: true\n    actions:\n      notify: [missing]\n"))
		require.NoError(t, err)
		require.ErrorContains(t, cfg.Validate(), "unknown destination")
	})

	t.Run("rejects unknown override fields", func(t *testing.T) {
		t.Parallel()

		_, err := Load(writeConfig(t, "rules:\n  builtin.brute-force:\n    enabled: true\n    aggregation:\n      threshhold: 5\n"))
		require.ErrorContains(t, err, "invalid Warden YAML")
	})

	t.Run("rejects duplicate rule names", func(t *testing.T) {
		t.Parallel()

		_, err := Load(writeConfig(t, "rules:\n  builtin.brute-force:\n    enabled: true\n  builtin.brute-force:\n    enabled: false\n"))
		require.ErrorContains(t, err, "invalid Warden YAML")
	})
}
