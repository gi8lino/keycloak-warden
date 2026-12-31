package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/gi8lino/keycloak-warden/internal/application/enforcement"
)

// ConfigureDestinations atomically binds both delivery workflows, expiry policies and enforcement budgets.
// Call before starting listeners or workers, after validating application admission.
func (s *Store) ConfigureDestinations(ctx context.Context, enforcementIdentities, notificationIdentities map[string]string, resolved []string, reconcile func(enforcement.AttemptLimitReconciler) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	defer tx.Rollback() // nolint:errcheck

	if err := bindTargetIdentities(ctx, tx, enforcementIdentities); err != nil {
		return err
	}

	if err := bindNotificationIdentities(ctx, tx, notificationIdentities); err != nil {
		return err
	}

	for _, name := range resolved {
		if _, ok := notificationIdentities[name]; !ok {
			return fmt.Errorf("unknown resolved notification destination %q", name)
		}
	}

	if err := configureResolved(ctx, tx, resolved); err != nil {
		return err
	}

	if err := reconcile(attemptReconciler{tx: tx}); err != nil {
		return err
	}

	if err := pruneDestinationIdentities(ctx, tx, enforcementIdentities, notificationIdentities); err != nil {
		return err
	}

	return tx.Commit()
}

// attemptReconciler keeps all startup budget updates in the configuration transaction.
type attemptReconciler struct {
	// tx is the open startup transaction.
	tx *sql.Tx
}

// ReconcileAttemptLimit persists the policy's statuses inside the startup transaction.
func (r attemptReconciler) ReconcileAttemptLimit(ctx context.Context, name string, limit enforcement.AttemptLimit) error {
	return reconcileAttemptLimit(ctx, r.tx, name, limit)
}

// pruneDestinationIdentities removes retired names only after admission and retained-reference checks.
func pruneDestinationIdentities(ctx context.Context, tx *sql.Tx, enforcement, notifications map[string]string) error {
	// JSON arrays bind arbitrary configured names without constructing SQL from configuration.
	targets, err := json.Marshal(slices.Sorted(maps.Keys(enforcement)))
	if err != nil {
		return err
	}

	recipients, err := json.Marshal(slices.Sorted(maps.Keys(notifications)))
	if err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `
DELETE FROM target_identities AS t
WHERE NOT EXISTS (SELECT 1 FROM json_each(?) WHERE value = t.name)
    AND NOT EXISTS (SELECT 1 FROM deliveries d WHERE d.destination = t.name)
    AND NOT EXISTS (SELECT 1 FROM delivery_history h WHERE h.destination = t.name)
    AND NOT EXISTS (SELECT 1 FROM ban_sources s WHERE s.destination = t.name)
    AND NOT EXISTS (SELECT 1 FROM expiry_recipients e WHERE e.destination = t.name)
    AND NOT EXISTS (SELECT 1 FROM source_changes s WHERE s.destination = t.name)
`, string(targets)); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `
DELETE FROM notification_identities AS n
WHERE NOT EXISTS (SELECT 1 FROM json_each(?) WHERE value = n.name)
    AND NOT EXISTS (SELECT 1 FROM notification_deliveries d WHERE d.destination = n.name)
    AND NOT EXISTS (SELECT 1 FROM expiry_recipients e WHERE e.recipient = n.name)
`, string(recipients)); err != nil {
		return err
	}

	return nil
}
