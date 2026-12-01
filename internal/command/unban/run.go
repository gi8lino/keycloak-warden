// Package unban invokes the authenticated application API to unblock IP addresses.
package unban

import (
	"context"
	"errors"
	"fmt"

	"github.com/gi8lino/keycloak-warden/internal/command/output"
	"github.com/gi8lino/keycloak-warden/pkg/client"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// run resolves validated addresses to active decision IDs and reports batch results.
func run(
	ctx context.Context,
	applicationURL, token string,
	addresses []string,
	routing model.ManualRouting,
	write output.Writer,
	opts ...client.Option,
) error {
	client, err := client.New(applicationURL, token, opts...)
	if err != nil {
		return err
	}

	active, err := client.List(ctx)
	if err != nil {
		return fmt.Errorf("list active bans: %w", err)
	}

	batch, failures := execute(ctx, client, addresses, decisionIDsByIP(active), routing)

	if err := write(batch); err != nil {
		failures = append(failures, err)
	}

	return errors.Join(failures...)
}
