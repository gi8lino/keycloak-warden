// Package ban invokes the authenticated application API to create manual bans.
package ban

import (
	"context"
	"errors"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/command/output"
	"github.com/gi8lino/keycloak-warden/pkg/client"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// run creates manual bans for validated addresses and reports batch results.
func run(
	ctx context.Context,
	applicationURL, token string,
	addresses []string,
	duration time.Duration,
	reason string,
	routing model.ManualRouting,
	write output.Writer,
	opts ...client.Option,
) error {
	client, err := client.New(applicationURL, token, opts...)
	if err != nil {
		return err
	}

	batch, failures := execute(ctx, client, addresses, duration, reason, routing)

	if err := write(batch); err != nil {
		failures = append(failures, err)
	}

	return errors.Join(failures...)
}
