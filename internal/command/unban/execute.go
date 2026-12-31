package unban

import (
	"context"
	"fmt"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/command/output"
	"github.com/gi8lino/keycloak-warden/pkg/client"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// execute releases each matching decision and records individual API failures.
func execute(
	ctx context.Context,
	api *client.Client,
	addresses []string,
	ids map[string]string,
	routing model.ManualRouting,
) (batch output.BatchResult, failures []error) {
	batch = output.BatchResult{
		Operation: output.OperationUnban,
		Results:   make([]output.Result, 0, len(addresses)),
	}

	for _, ip := range addresses {
		if err := ctx.Err(); err != nil {
			failures = append(failures, err)
			break
		}

		id, exists := ids[ip]
		if !exists {
			failures = append(failures, fmt.Errorf("failed %s: %w", ip, bans.ErrNotFound))
			batch.Failed++
			batch.Results = append(batch.Results, output.Result{
				IPAddress: ip,
				Error:     bans.ErrNotFound.Error(),
			})
			continue
		}

		record, err := api.Unban(ctx, id, routing)
		if err != nil {
			failures = append(failures, fmt.Errorf("failed %s: %w", ip, err))
			batch.Failed++
			batch.Results = append(batch.Results, output.Result{
				IPAddress: ip,
				Error:     err.Error(),
			})
			continue
		}

		batch.Results = append(batch.Results, output.Result{
			IPAddress: ip,
			Success:   true,
			Ban:       &record,
		})
		batch.Succeeded++
	}

	return batch, failures
}

// decisionIDsByIP indexes active decisions for CLI address-based unban requests.
func decisionIDsByIP(records []model.BanSummary) map[string]string {
	ids := make(map[string]string, len(records))
	for _, record := range records {
		ids[record.Decision.IP] = record.Decision.ID
	}

	return ids
}
