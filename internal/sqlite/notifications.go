package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
	"uuid"

	"github.com/gi8lino/keycloak-warden/internal/application/notifications"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// EnqueueNotification persists an immutable occurrence in the originating transaction.
func (t *transaction) EnqueueNotification(ctx context.Context, occurrence model.Notification, destinations []string) error {
	if len(destinations) == 0 {
		return nil
	}

	if occurrence.ID == "" {
		occurrence.ID = uuid.NewV7().String()
	}

	payload, err := json.Marshal(occurrence)
	if err != nil {
		return err
	}

	decisionID, incidentID, ip := notificationReferences(occurrence)
	at := occurrence.At.UnixMilli()
	const insert = `
INSERT INTO notification_deliveries (
    id, occurrence_id, kind, destination, payload, next_at, identity,
    decision_id, incident_id, ip, occurred_at
)
VALUES (
    ?1, ?2, ?3, ?4, ?5, ?6,
    (SELECT identity FROM notification_identities WHERE name = ?4),
    ?7, ?8, ?9, ?6
)
`

	for _, destination := range destinations {
		_, err := t.tx.ExecContext(ctx, insert,
			uuid.NewV7().String(), occurrence.ID, occurrence.Kind, destination,
			string(payload), at, decisionID, incidentID, ip,
		)
		if err != nil {
			return err
		}
	}

	t.notificationChanged = true

	return nil
}

// notificationReferences preserves the original links even after decision cleanup.
func notificationReferences(n model.Notification) (decisionID, incidentID, ip string) {
	switch {
	case n.Incident != nil:
		return n.Incident.DecisionID, n.Incident.ID, n.Incident.IP
	case n.Manual != nil:
		return n.Manual.Decision.ID, "", n.Manual.Decision.IP
	case n.Expiry != nil:
		return n.Expiry.Decision.ID, "", n.Expiry.Decision.IP
	}

	return "", "", ""
}

// ManagedNotificationTargets returns destinations with unfinished occurrence work or expiry subscriptions.
func (s *Store) ManagedNotificationTargets(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT destination
FROM notification_deliveries
WHERE state = 'pending'

UNION

SELECT recipient
FROM expiry_recipients
ORDER BY 1
`)
	if err != nil {
		return nil, err
	}

	defer rows.Close() // nolint:errcheck

	var names []string
	for rows.Next() {
		var name string

		if err := rows.Scan(&name); err != nil {
			return nil, err
		}

		names = append(names, name)
	}

	return names, rows.Err()
}

// BindNotificationIdentities rejects removal or reassignment of destinations with pending jobs or expiry subscriptions.
func (s *Store) BindNotificationIdentities(ctx context.Context, identities map[string]string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	defer tx.Rollback() // nolint:errcheck

	if err := bindNotificationIdentities(ctx, tx, identities); err != nil {
		return err
	}

	return tx.Commit()
}

// bindNotificationIdentities checks and binds occurrence destinations in the caller's transaction.
func bindNotificationIdentities(ctx context.Context, tx *sql.Tx, identities map[string]string) error {
	rows, err := tx.QueryContext(ctx, `
SELECT DISTINCT
    n.name,
    n.identity
FROM notification_identities AS n
WHERE EXISTS (
        SELECT 1
        FROM notification_deliveries AS d
        WHERE d.destination = n.name
            AND d.state = 'pending'
    )
    OR EXISTS (
        SELECT 1
        FROM expiry_recipients AS r
        WHERE r.recipient = n.name
    )
ORDER BY n.name
`)
	if err != nil {
		return err
	}

	for rows.Next() {
		var name, identity string

		if err := rows.Scan(&name, &identity); err != nil {
			_ = rows.Close()
			return err
		}

		if identities[name] != identity {
			_ = rows.Close()
			return fmt.Errorf("notification destination %q has pending deliveries or expiry subscriptions; drain or release them before removal or reassignment", name)
		}
	}

	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}

	if err := rows.Close(); err != nil {
		return err
	}

	for _, name := range slices.Sorted(maps.Keys(identities)) {
		if identities[name] == "" {
			return fmt.Errorf("notification destination %q has no identity", name)
		}

		if _, err := tx.ExecContext(ctx, `
INSERT INTO notification_identities (name, identity)
VALUES (?, ?)
ON CONFLICT (name) DO UPDATE SET identity = excluded.identity
`, name, identities[name]); err != nil {
			return err
		}
	}

	return nil
}

// NextNotification returns the oldest ready occurrence, preserving FIFO within each destination.
func (s *Store) NextNotification(ctx context.Context, now time.Time) (*notifications.Job, error) {
	var job notifications.Job
	var payload string
	var delay int64
	err := s.db.QueryRowContext(ctx, `
SELECT d.id, d.destination, d.payload, d.attempts, d.delay, d.retry_baseline
FROM notification_deliveries AS d
WHERE d.state = 'pending'
    AND d.next_at <= ?
    AND NOT EXISTS (
        SELECT 1
        FROM notification_deliveries AS older
        WHERE older.destination = d.destination
            AND older.state = 'pending'
            AND older.sequence < d.sequence
    )
ORDER BY d.next_at, d.sequence
LIMIT 1
`, now.UnixMilli()).Scan(&job.ID, &job.Destination, &payload, &job.Attempts, &delay, &job.RetryBaseline)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}

	if err != nil {
		return nil, err
	}

	if err := json.Unmarshal([]byte(payload), &job.Notification); err != nil {
		return nil, fmt.Errorf("decode persisted notification %s: %w", job.ID, err)
	}

	job.Delay = time.Duration(delay) * time.Millisecond

	return &job, nil
}

// NextNotificationDeadline returns the earliest head-of-queue deadline across destinations.
func (s *Store) NextNotificationDeadline(ctx context.Context) (time.Time, error) {
	var deadline sql.NullInt64

	err := s.db.QueryRowContext(ctx, `
SELECT MIN(d.next_at)
FROM notification_deliveries AS d
WHERE d.state = 'pending'
    AND NOT EXISTS (
        SELECT 1
        FROM notification_deliveries AS older
        WHERE older.destination = d.destination
            AND older.state = 'pending'
            AND older.sequence < d.sequence
    )
`).Scan(&deadline)
	if err != nil || !deadline.Valid {
		return time.Time{}, err
	}

	return time.UnixMilli(deadline.Int64).UTC(), nil
}

// FinishNotification persists the application's completed attempt or retry outcome.
func (s *Store) FinishNotification(ctx context.Context, job notifications.Job, completion notifications.Completion) error {
	var completed any
	if !completion.CompletedAt.IsZero() {
		completed = completion.CompletedAt.UnixMilli()
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	defer tx.Rollback() // nolint:errcheck

	result, err := tx.ExecContext(
		ctx,
		`
UPDATE notification_deliveries
SET attempts = ?,
    state = ?,
    next_at = ?,
    delay = ?,
    completed_at = ?
WHERE id = ?
    AND state = 'pending'
    AND attempts = ?
    AND retry_baseline = ?
`,
		completion.Attempts,
		completion.State,
		completion.NextAt.UnixMilli(),
		completion.Delay.Milliseconds(),
		completed,
		job.ID,
		job.Attempts,
		job.RetryBaseline,
	)
	if err != nil {
		return err
	}

	count, err := result.RowsAffected()
	if err != nil {
		return err
	}

	if count != 1 {
		return errors.New("notification job changed before completion")
	}

	if completion.Attempted {
		var message any
		if completion.Error != "" {
			message = completion.Error
		}

		if _, err := tx.ExecContext(ctx, `
INSERT INTO notification_attempts (delivery_id, number, completed_at, error)
VALUES (?, ?, ?, ?)
`, job.ID, completion.Attempts, completion.At.UnixMilli(), message); err != nil {
			return err
		}
	}

	return tx.Commit()
}
