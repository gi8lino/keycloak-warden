package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

const (
	// incrementalVacuumMode is SQLite's auto_vacuum value for incremental reclamation.
	incrementalVacuumMode = 2
	// vacuumPageLimit caps each optimization at 16 MiB with 4 KiB pages.
	vacuumPageLimit = 4096
)

// Prune removes expired observations, historical records and fully resolved decisions atomically.
// Returned counts include rows deleted by foreign-key cascades.
func (s *Store) Prune(ctx context.Context, observationCutoff, incidentCutoff time.Time) (map[string]int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}

	defer tx.Rollback() // nolint:errcheck

	before, err := pruneCounts(ctx, tx)
	if err != nil {
		return nil, err
	}

	if err := pruneIncidentsAndNotifications(ctx, tx, incidentCutoff); err != nil {
		return nil, err
	}

	if err := pruneObservations(ctx, tx, observationCutoff); err != nil {
		return nil, err
	}

	if err := pruneEnforcement(ctx, tx, incidentCutoff); err != nil {
		return nil, err
	}

	after, err := pruneCounts(ctx, tx)
	if err != nil {
		return nil, err
	}

	for table, count := range before {
		before[table] = count - after[table]
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	return before, nil
}

// pruneCounts counts affected tables under the write transaction, including cascade children.
func pruneCounts(ctx context.Context, tx *sql.Tx) (map[string]int64, error) {
	tables := []string{
		"event_observations", "incidents", "notification_deliveries", "notification_attempts",
		"notification_retries", "delivery_history", "delivery_attempts", "delivery_retries",
		"decision_revisions", "source_changes", "ban_generations", "decisions", "deliveries", "destination_backoff",
	}
	counts := make(map[string]int64, len(tables))
	for _, table := range tables {
		var count int64
		// Table names are fixed internal schema identifiers, not input.
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&count); err != nil {
			return nil, fmt.Errorf("count %s for pruning: %w", table, err)
		}

		counts[table] = count
	}

	return counts, nil
}

// pruneResolvedDecisions removes decisions only after all state, references and audit records are safe to discard.
func pruneResolvedDecisions(ctx context.Context, tx *sql.Tx, cutoff time.Time) error {
	// Materialize candidates once: deliveries reference decisions without ON DELETE CASCADE.
	// The temporary table and all deletions share the caller's transaction.
	if _, err := tx.ExecContext(ctx, `
CREATE TEMP TABLE prune_decisions AS
SELECT d.ip
FROM decisions d
WHERE d.state = 'unbanned'
    AND EXISTS (
        SELECT 1
        FROM decision_revisions r
        WHERE r.ip = d.ip
            AND r.revision = d.revision
            AND r.changed_at <= ?
    )
    AND NOT EXISTS (
        SELECT 1
        FROM decision_revisions r
        WHERE r.ip = d.ip
            AND r.changed_at > ?
    )
    AND NOT EXISTS (
        SELECT 1
        FROM ban_sources s
        WHERE s.ip = d.ip
    )
    AND NOT EXISTS (
        SELECT 1
        FROM expiry_recipients e
        WHERE e.ip = d.ip
    )
    AND NOT EXISTS (
        SELECT 1
        FROM deliveries q
        WHERE q.ip = d.ip
            AND (
                q.state <> 'unbanned'
                OR q.acknowledged < q.revision
            )
    )
    AND NOT EXISTS (
        SELECT 1
        FROM event_observations o
        WHERE o.ip = d.ip
    )
    AND NOT EXISTS (
        SELECT 1
        FROM source_changes s
        WHERE s.ip = d.ip
    )
    AND NOT EXISTS (
        SELECT 1
        FROM delivery_history h
        WHERE h.ip = d.ip
            AND h.acknowledged_at > ?
    )
    AND NOT EXISTS (
        SELECT 1
        FROM delivery_attempts a
        WHERE a.ip = d.ip
            AND a.completed_at > ?
    )
    AND NOT EXISTS (
        SELECT 1
        FROM delivery_retries r
        WHERE r.ip = d.ip
            AND r.requested_at > ?
    )
    AND d.id NOT IN (
        SELECT decision_id
        FROM incidents
        WHERE decision_id <> ''
    )
    AND d.id NOT IN (
        SELECT
            COALESCE(
                json_extract(payload, '$.incident.decisionId'),
                json_extract(payload, '$.manual.decision.id'),
                json_extract(payload, '$.expiry.decision.id'),
                ''
            )
        FROM notification_deliveries
    )
`, cutoff.UnixMilli(), cutoff.UnixMilli(), cutoff.UnixMilli(), cutoff.UnixMilli(), cutoff.UnixMilli()); err != nil {
		return fmt.Errorf("select resolved decisions: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `
DELETE FROM deliveries
WHERE ip IN (
        SELECT ip
        FROM prune_decisions
    )
`); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `
DELETE FROM decisions
WHERE ip IN (
        SELECT ip
        FROM prune_decisions
    )
`); err != nil {
		return err
	}

	_, err := tx.ExecContext(ctx, `DROP TABLE prune_decisions`)
	return err
}

// Optimize refreshes SQLite query-planner statistics and reclaims a bounded number of free pages.
func (s *Store) Optimize(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, "PRAGMA optimize"); err != nil {
		return fmt.Errorf("optimize sqlite database: %w", err)
	}

	return s.reclaimPages(ctx)
}

// reclaimPages performs incremental vacuum only on databases configured for it.
func (s *Store) reclaimPages(ctx context.Context) error {
	var mode int

	if err := s.db.QueryRowContext(ctx, "PRAGMA auto_vacuum").Scan(&mode); err != nil {
		return err
	}

	if mode != incrementalVacuumMode {
		return nil
	}

	// Step through all results: SQLite may emit one row for each reclaimed page.
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf("PRAGMA incremental_vacuum(%d)", vacuumPageLimit))
	if err != nil {
		return fmt.Errorf("reclaim sqlite pages: %w", err)
	}

	defer rows.Close() // nolint:errcheck
	for rows.Next() {
	}

	if err := rows.Err(); err != nil {
		return fmt.Errorf("reclaim sqlite pages: %w", err)
	}

	if err := rows.Close(); err != nil {
		return err
	}

	// A passive checkpoint allows reclaimed pages to reach the main database without waiting for readers.
	_, err = s.db.ExecContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)")
	return err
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
    AND (h.acknowledged_at IS NULL OR h.acknowledged_at <= ?)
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
`, cutoff.UnixMilli(), cutoff.UnixMilli(), cutoff.UnixMilli(), cutoff.UnixMilli()); err != nil {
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

// pruneIncidentsAndNotifications removes expired audit and completed notification records.
func pruneIncidentsAndNotifications(ctx context.Context, tx *sql.Tx, incidentCutoff time.Time) error {
	if err := pruneAuditHistory(ctx, tx, incidentCutoff); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `
DELETE FROM incidents
WHERE observed_at <= ?
`, incidentCutoff.UnixMilli()); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `
DELETE FROM notification_deliveries
WHERE state <> 'pending' AND completed_at <= ?
`, incidentCutoff.UnixMilli()); err != nil {
		return err
	}

	return nil
}

// pruneObservations removes expired observations and obsolete generation fences.
func pruneObservations(ctx context.Context, tx *sql.Tx, observationCutoff time.Time) error {
	if _, err := tx.ExecContext(ctx, `
DELETE FROM event_observations
WHERE received <= ?
`, observationCutoff.UnixMilli()); err != nil {
		return err
	}

	// A scoped cutoff is redundant once no retained observation predates it.
	if _, err := tx.ExecContext(ctx, `
DELETE FROM ban_generations AS g
WHERE NOT EXISTS (
    SELECT 1
    FROM event_observations o
    WHERE o.ip = g.ip
        AND o.generation < g.generation
)
`); err != nil {
		return err
	}

	return nil
}

// pruneEnforcement removes resolved decisions and unused destination backoff.
func pruneEnforcement(ctx context.Context, tx *sql.Tx, incidentCutoff time.Time) error {
	if err := pruneResolvedDecisions(ctx, tx, incidentCutoff); err != nil {
		return err
	}

	// Backoff is needed only while a destination owns an unacknowledged revision.
	if _, err := tx.ExecContext(ctx, `
DELETE FROM destination_backoff AS b
WHERE NOT EXISTS (
        SELECT 1
        FROM deliveries d
        WHERE d.destination = b.destination
            AND d.acknowledged < d.revision
    )
`); err != nil {
		return err
	}

	return nil
}
