package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/application/query"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// activitySQL joins IP-keyed child records to their owning decision. Incidents
// and notifications carry their own decision IDs and can outlive a ban.
const activitySQL = `
WITH notices AS (
    SELECT id, destination, kind, occurred_at, sequence, decision_id AS owner, ip
    FROM notification_deliveries
),
events (
    at, kind, action, owner, ip, revision, destination, detail,
    actor, attempt, reference, seq, expires, state, source
) AS (
    SELECT
        changed_at, 'source', action, d.id, s.ip, 0, destination, reason,
        '', 0, '', s.id, s.expires, '', s.kind
    FROM source_changes s
    JOIN decisions d USING (ip)

    UNION ALL

    SELECT
        changed_at, 'decision', cause, d.id, r.ip, r.revision, '', '',
        '', 0, '', sequence, r.expires, r.state, ''
    FROM decision_revisions r
    JOIN decisions d USING (ip)

    UNION ALL

    SELECT
        completed_at, 'attempt', IIF(error IS NULL, 'succeeded', 'failed'),
        d.id, a.ip, a.revision, destination, COALESCE(error, ''),
        '', number, '', number, NULL, '', ''
    FROM delivery_attempts a
    JOIN decisions d USING (ip)

    UNION ALL

    SELECT
        requested_at, 'retry', 'requested', d.id, r.ip, r.revision, destination, '',
        actor, 0, '', r.id, NULL, '', ''
    FROM delivery_retries r
    JOIN decisions d USING (ip)

    UNION ALL

    SELECT
        observed_at, 'incident', rule, decision_id, ip, decision_revision, '',
        TRIM(event_type || ' ' || operation_type || ' ' || resource_type)
            || ' · ' || realm_id
            || ' · ' || count || '/' || threshold || ' in ' || window
            || IIF(client_id = '', '', ' · ' || client_id)
            || IIF(user_id = '', '', ' · ' || user_id),
        '', 0, id, id, ban_until, '', ''
    FROM incidents

    UNION ALL

    SELECT
        occurred_at, 'notification', 'queued', owner, ip, 0, destination, kind,
        '', 0, id, sequence, NULL, '', ''
    FROM notices

    UNION ALL

    SELECT
        completed_at, 'notification', IIF(error IS NULL, 'delivered', 'failed'),
        owner, ip, 0, destination, COALESCE(error, kind),
        '', number, n.id, sequence, NULL, '', ''
    FROM notification_attempts a
    JOIN notices n ON a.delivery_id = n.id

    UNION ALL

    SELECT
        requested_at, 'notification', 'retry', owner, ip, 0, destination, kind,
        actor, 0, n.id, r.id, NULL, '', ''
    FROM notification_retries r
    JOIN notices n ON r.delivery_id = n.id
)
SELECT
    at, kind, action, owner, ip, revision, destination, SUBSTR(detail, 1, 512),
    actor, attempt, reference, expires, state, source
FROM events
WHERE at IS NOT NULL
    AND (
        (?4 = 0 AND (?1 = '' OR owner = ?1))
        OR (
            ?4 = 1
            AND (
                (kind = 'incident' AND reference = ?1)
                OR (
                    kind = 'notification'
                    AND reference IN (
                        SELECT id
                        FROM notification_deliveries
                        WHERE incident_id = ?1
                    )
                )
            )
        )
    )
ORDER BY at DESC, kind, owner, revision DESC, destination, seq DESC, action, attempt DESC, reference
LIMIT ?2 OFFSET ?3
`

// Activity returns retained events in one snapshot with deterministic tie breaks.
func (s *Store) Activity(ctx context.Context, id string, b query.Query) (model.ActivityPage, error) {
	out := model.ActivityPage{Page: b.Page, Items: []model.ActivityEvent{}}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback() // nolint:errcheck

	if id != "" {
		var found int
		err = tx.QueryRowContext(ctx, "SELECT 1 FROM decisions WHERE id = ?", id).Scan(&found)
		if errors.Is(err, sql.ErrNoRows) {
			return out, bans.ErrNotFound
		}

		if err != nil {
			return out, err
		}
	}

	out, err = readActivity(ctx, tx, id, b, false)
	if err != nil {
		return out, err
	}
	return out, tx.Commit()
}

// readActivity scopes a page to a decision, a standalone incident or the global feed.
func readActivity(ctx context.Context, tx *sql.Tx, id string, b query.Query, recorded bool) (model.ActivityPage, error) {
	out := model.ActivityPage{Page: b.Page, Items: []model.ActivityEvent{}}
	rows, err := tx.QueryContext(ctx, activitySQL, id, b.Limit+1, b.Offset, recorded)
	if err != nil {
		return out, err
	}
	defer rows.Close() // nolint:errcheck

	for rows.Next() {
		if len(out.Items) == b.Limit {
			out.NextPage = b.Page + 1
			break
		}

		item, err := scanActivityEvent(rows)
		if err != nil {
			return out, err
		}

		out.Items = append(out.Items, item)
	}

	if err := rows.Err(); err != nil {
		return out, err
	}

	if err := rows.Close(); err != nil {
		return out, err
	}

	return out, nil
}

// scanActivityEvent reads one activity event and converts stored timestamps to UTC.
func scanActivityEvent(rows *sql.Rows) (model.ActivityEvent, error) {
	var item model.ActivityEvent
	var at int64
	var expires sql.NullInt64

	err := rows.Scan(
		&at, &item.Kind, &item.Action, &item.DecisionID, &item.IP,
		&item.Revision, &item.Destination, &item.Detail, &item.Actor,
		&item.Attempt, &item.Reference, &expires, &item.State, &item.SourceKind,
	)
	if err != nil {
		return model.ActivityEvent{}, err
	}

	item.At = time.UnixMilli(at).UTC()
	item.ExpiresAt = optionalTime(expires)

	return item, nil
}
