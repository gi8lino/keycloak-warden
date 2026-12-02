package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Prune removes old observations independently of delivery activity.
func (s *Store) Prune(ctx context.Context, observationCutoff, incidentCutoff time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // nolint:errcheck

	// Prune only superseded audit history; current work remains available for retries and inspection.
	if err := pruneAuditHistory(ctx, tx, incidentCutoff); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM incidents WHERE observed_at <= ?`, incidentCutoff.UnixMilli()); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
DELETE FROM notification_deliveries
WHERE state <> 'pending'
    AND completed_at <= ?
`, incidentCutoff.UnixMilli()); err != nil {
		return err
	}

	_, err = tx.ExecContext(
		ctx,
		`
DELETE FROM event_observations
WHERE received <= ?
`,
		observationCutoff.UnixMilli(),
	)
	if err != nil {
		return err
	}

	return tx.Commit()
}

// Optimize refreshes SQLite query-planner statistics without rebuilding the database.
func (s *Store) Optimize(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "PRAGMA optimize")
	if err != nil {
		return fmt.Errorf("optimize sqlite database: %w", err)
	}

	return nil
}

// pruneAuditHistory removes old journal rows without deleting current delivery or decision state.
func pruneAuditHistory(ctx context.Context, tx *sql.Tx, cutoff time.Time) error {
	// A recent attempt or explicit retry keeps its whole historical delivery group.
	if _, err := tx.ExecContext(ctx, `
DELETE FROM delivery_history AS h
WHERE EXISTS (
    SELECT 1 FROM decision_revisions r
    WHERE r.ip = h.ip AND r.revision = h.revision AND r.changed_at <= ?
)
AND NOT EXISTS (
    SELECT 1 FROM deliveries d
    WHERE d.ip = h.ip AND d.destination = h.destination AND d.revision = h.revision
)
AND NOT EXISTS (
    SELECT 1 FROM delivery_attempts a
    WHERE a.ip = h.ip AND a.destination = h.destination AND a.revision = h.revision
      AND a.completed_at > ?
)
AND NOT EXISTS (
    SELECT 1 FROM delivery_retries r
    WHERE r.ip = h.ip AND r.destination = h.destination AND r.revision = h.revision
      AND r.requested_at > ?
)
`, cutoff.UnixMilli(), cutoff.UnixMilli(), cutoff.UnixMilli()); err != nil {
		return err
	}

	// Retain the latest aggregate snapshot and revisions still referenced by delivery history.
	if _, err := tx.ExecContext(ctx, `
DELETE FROM decision_revisions AS r
WHERE changed_at <= ?
AND NOT EXISTS (SELECT 1 FROM decisions d WHERE d.ip = r.ip AND d.revision = r.revision)
AND NOT EXISTS (SELECT 1 FROM delivery_history h WHERE h.ip = r.ip AND h.revision = r.revision)
`, cutoff.UnixMilli()); err != nil {
		return err
	}

	_, err := tx.ExecContext(ctx, `
DELETE FROM source_changes
WHERE changed_at <= ?
`, cutoff.UnixMilli())
	return err
}
