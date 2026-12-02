package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeliveryRetryPolicy(t *testing.T) {
	t.Parallel()

	const rules = `rules:
  builtin.brute-force:
    enabled: true
`

	t.Run("uses defaults when delivery is omitted", func(t *testing.T) {
		t.Parallel()

		cfg, err := Load(writeConfig(t, rules))
		require.NoError(t, err)
		require.NoError(t, cfg.Validate())

		policy := cfg.Delivery.RetryPolicy()

		assert.Equal(t, 10*time.Second, policy.InitialDelay)
		assert.Equal(t, 5*time.Minute, policy.MaxDelay)
	})

	t.Run("uses shared YAML overrides", func(t *testing.T) {
		t.Parallel()

		cfg, err := Load(writeConfig(t, rules+`delivery:
  retry-initial-delay: 2s
  retry-max-delay: 30s
`))
		require.NoError(t, err)
		require.NoError(t, cfg.Validate())

		policy := cfg.Delivery.RetryPolicy()

		assert.Equal(t, 2*time.Second, policy.InitialDelay)
		assert.Equal(t, 30*time.Second, policy.MaxDelay)
	})

	t.Run("retains default maximum when only initial delay is overridden", func(t *testing.T) {
		t.Parallel()

		cfg, err := Load(writeConfig(t, rules+`delivery:
  retry-initial-delay: 2s
`))
		require.NoError(t, err)
		require.NoError(t, cfg.Validate())

		policy := cfg.Delivery.RetryPolicy()

		assert.Equal(t, 2*time.Second, policy.InitialDelay)
		assert.Equal(t, 5*time.Minute, policy.MaxDelay)
	})

	t.Run("retains default initial delay when only maximum is overridden", func(t *testing.T) {
		t.Parallel()

		cfg, err := Load(writeConfig(t, rules+`delivery:
  retry-max-delay: 30s
`))
		require.NoError(t, err)
		require.NoError(t, cfg.Validate())

		policy := cfg.Delivery.RetryPolicy()

		assert.Equal(t, 10*time.Second, policy.InitialDelay)
		assert.Equal(t, 30*time.Second, policy.MaxDelay)
	})
}
