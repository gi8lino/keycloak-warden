// Package maintenance exposes Warden's authenticated database housekeeping API through the CLI.
package maintenance

import (
	"context"
	"fmt"

	"github.com/gi8lino/keycloak-warden/internal/command/output"
	"github.com/gi8lino/keycloak-warden/pkg/client"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// Action identifies a supported remote maintenance command.
type Action string

const (
	// ActionStatus reports the most recent maintenance outcomes.
	ActionStatus Action = "status"
	// ActionPrune removes expired failure observations without touching decisions.
	ActionPrune Action = "prune"
	// ActionOptimize refreshes SQLite's query planner statistics.
	ActionOptimize Action = "optimize"
)

// Run calls the authenticated application API and encodes the returned status.
func Run(ctx context.Context, applicationURL, token string, action Action, write output.Writer, opts ...client.Option) error {
	api, err := client.New(applicationURL, token, opts...)
	if err != nil {
		return err
	}

	var status model.Maintenance
	switch action {
	case ActionStatus:
		snapshot, readErr := api.SystemStatus(ctx)
		if readErr != nil {
			return readErr
		}

		status = snapshot.Maintenance
	case ActionPrune:
		status, err = api.PruneObservations(ctx)
	case ActionOptimize:
		status, err = api.OptimizeDatabase(ctx)
	default:
		return fmt.Errorf("unsupported maintenance action %q", action)
	}

	if err != nil {
		return err
	}

	return write(status)
}
