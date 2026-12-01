package config

import (
	"fmt"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/destinations"
	"github.com/gi8lino/keycloak-warden/internal/retry"
)

// Delivery defines shared retry policy for enforcement and notifications.
type Delivery struct {
	// MaxAttempts limits attempts per revision or occurrence; omission uses the default.
	MaxAttempts *int `yaml:"max-attempts"`
	// RetryInitialDelay overrides the initial retry pause.
	RetryInitialDelay time.Duration `yaml:"retry-initial-delay"`
	// RetryMaxDelay overrides the maximum retry pause.
	RetryMaxDelay time.Duration `yaml:"retry-max-delay"`
}

// AttemptLimit returns the effective shared attempt limit.
func (d Delivery) AttemptLimit() int {
	if d.MaxAttempts != nil {
		return *d.MaxAttempts
	}

	return retry.DefaultMaxAttempts
}

// RetryPolicy returns the effective retry settings.
func (d Delivery) RetryPolicy() retry.RetryPolicy {
	policy := retry.DefaultRetryPolicy()

	if d.RetryInitialDelay != 0 {
		policy.InitialDelay = d.RetryInitialDelay
	}

	if d.RetryMaxDelay != 0 {
		policy.MaxDelay = d.RetryMaxDelay
	}

	return policy
}

// Validate checks shared delivery settings, even without configured destinations.
func (d Delivery) Validate() error {
	if err := destinations.ValidateMaxAttempts(d.MaxAttempts); err != nil {
		return fmt.Errorf("delivery: %w", err)
	}

	if err := d.RetryPolicy().Validate(); err != nil {
		return fmt.Errorf("delivery: %w", err)
	}

	return nil
}
