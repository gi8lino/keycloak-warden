package config

import (
	"fmt"
	"maps"
	"slices"

	"github.com/gi8lino/keycloak-warden/internal/retry"
)

// RetryPolicy returns the effective retry settings.
func (d Destinations) RetryPolicy() retry.RetryPolicy {
	policy := retry.DefaultRetryPolicy()

	if d.RetryInitialDelay != 0 {
		policy.InitialDelay = d.RetryInitialDelay
	}

	if d.RetryMaxDelay != 0 {
		policy.MaxDelay = d.RetryMaxDelay
	}

	return policy
}

// validate checks common retry settings and webhook definitions.
func (d Destinations) validate(scope string) error {
	if err := validateMaxAttempts(scope, d.MaxAttempts); err != nil {
		return err
	}

	if err := d.RetryPolicy().Validate(); err != nil {
		return fmt.Errorf("%s: %w", scope, err)
	}

	for _, name := range slices.Sorted(maps.Keys(d.Webhook)) {
		if err := validateWebhookTarget(name, d.Webhook[name]); err != nil {
			return fmt.Errorf("%s: %w", scope, err)
		}
	}

	return nil
}
