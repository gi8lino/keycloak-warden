package sqlite

import (
	"context"
	"database/sql"
	"fmt"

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
