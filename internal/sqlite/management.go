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

// decisionStatusSQL calculates lifecycle and delivery status for both list and detail reads.
const decisionStatusSQL = `
CASE
    WHEN d.state = 'banned' AND d.expires > ?1 THEN 'active'
    WHEN d.state = 'banned' OR r.cause = 'expiry' THEN 'expired'
    ELSE 'released'
END AS lifecycle,
(
    SELECT CASE MAX(
        CASE h.status
            WHEN 'exhausted' THEN 4
            WHEN 'retrying' THEN 3
            WHEN 'pending' THEN 2
            WHEN 'delivered' THEN 1
            ELSE 0
        END
    )
        WHEN 4 THEN 'exhausted'
        WHEN 3 THEN 'retrying'
        WHEN 2 THEN 'pending'
        WHEN 1 THEN 'delivered'
        ELSE 'unknown'
    END
    FROM deliveries t
    LEFT JOIN delivery_history h USING (ip, destination, revision)
    WHERE t.ip = d.ip
) AS enforcement
`

// ManagedBans selects one page and its latest rule labels in one query.
func (s *Store) ManagedBans(ctx context.Context, f model.BanFilter, b query.Query, now time.Time) (model.BanPage, error) {
	out := model.BanPage{Page: b.Page, Items: []model.BanSummary{}}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback() // nolint:errcheck

	rows, err := tx.QueryContext(ctx, `
WITH directory AS (
    SELECT
        d.id,
        d.ip,
        d.revision,
        d.state,
        d.expires,
        r.changed_at,
        `+decisionStatusSQL+`,
        COALESCE((
            SELECT SUBSTR(reason, 1, 512)
            FROM source_changes
            WHERE ip = d.ip AND reason <> ''
            ORDER BY id DESC
            LIMIT 1
        ), '') AS reason
    FROM decisions d
    LEFT JOIN decision_revisions r ON r.ip = d.ip AND r.revision = d.revision
    WHERE (
        ?2 = ''
        OR EXISTS (
            SELECT 1
            FROM source_changes
            WHERE ip = d.ip AND kind = ?2
        )
    )
    AND (
        ?3 = ''
        OR EXISTS (
            SELECT 1
            FROM deliveries
            WHERE ip = d.ip AND destination = ?3
        )
    )
    AND (
        ?4 = ''
        OR INSTR(LOWER(d.ip), LOWER(?4))
        OR EXISTS (
            SELECT 1
            FROM source_changes
            WHERE ip = d.ip AND INSTR(LOWER(reason), LOWER(?4))
        )
        OR EXISTS (
            SELECT 1
            FROM incidents
            WHERE decision_id = d.id
                AND (
                    INSTR(LOWER(rule), LOWER(?4))
                    OR INSTR(LOWER(realm_id), LOWER(?4))
                    OR INSTR(LOWER(client_id), LOWER(?4))
                    OR INSTR(LOWER(user_id), LOWER(?4))
                )
        )
    )
)
SELECT
    d.id AS record_id,
    d.ip,
    d.revision,
    d.state,
    d.expires,
    lifecycle,
    enforcement,
    reason,
    COALESCE(i.rule, ''),
    COALESCE(i.realm_id, ''),
    MAX(COALESCE(d.changed_at, 0), COALESCE(i.observed_at, 0)) AS changed
FROM directory d
LEFT JOIN incidents i ON i.id = (
    SELECT id
    FROM incidents
    WHERE decision_id = d.id
    ORDER BY id DESC
    LIMIT 1
)
WHERE (?5 IN ('all', 'overview') OR lifecycle = ?5)
    AND (?6 = '' OR enforcement = ?6)

UNION ALL

SELECT
    id,
    COALESCE(NULLIF(ip, ''), group_key),
    0,
    '',
    0,
    'recorded',
    '',
    '',
    rule,
    realm_id,
    observed_at
FROM incidents i
WHERE ?5 IN ('overview', 'recorded')
    AND ?2 = ''
    AND ?3 = ''
    AND ?6 = ''
    AND NOT EXISTS (
        SELECT 1
        FROM decisions
        WHERE id = i.decision_id
    )
    AND (
        ?4 = ''
        OR INSTR(LOWER(ip), LOWER(?4))
        OR INSTR(LOWER(group_key), LOWER(?4))
        OR INSTR(LOWER(rule), LOWER(?4))
        OR INSTR(LOWER(realm_id), LOWER(?4))
        OR INSTR(LOWER(client_id), LOWER(?4))
        OR INSTR(LOWER(user_id), LOWER(?4))
    )
ORDER BY changed DESC, record_id DESC
LIMIT ?7 OFFSET ?8
`, now.UnixMilli(), f.Source, f.Destination, f.Search, f.State, f.Enforcement, b.Limit+1, b.Offset)
	if err != nil {
		return out, err
	}
	defer rows.Close() // nolint:errcheck

	for rows.Next() {
		if len(out.Items) == b.Limit {
			out.NextPage = b.Page + 1
			break
		}

		item, err := scanBanSummary(rows)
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

	return out, tx.Commit()
}

// BanDetails reads status, routing and the last linked incident in the same transaction.
func (s *Store) BanDetails(ctx context.Context, id string, now time.Time) (model.BanDetails, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return model.BanDetails{}, err
	}
	defer tx.Rollback() // nolint:errcheck

	details, err := readDetails(ctx, tx, id, now)
	if err != nil {
		return model.BanDetails{}, err
	}
	return details, tx.Commit()
}

// readDetails loads the decision and Keycloak context in the caller's snapshot.
func readDetails(ctx context.Context, tx *sql.Tx, id string, now time.Time) (model.BanDetails, error) {
	record, err := readBan(ctx, tx, id, now)
	if err != nil {
		return model.BanDetails{}, err
	}

	const statusQuery = `
SELECT` + decisionStatusSQL + `
FROM decisions d
LEFT JOIN decision_revisions r ON r.ip = d.ip AND r.revision = d.revision
WHERE d.id = ?2
`
	details := model.BanDetails{Record: record}
	err = tx.QueryRowContext(ctx, statusQuery, now.UnixMilli(), id).Scan(&details.State, &details.Enforcement)
	if err != nil {
		return model.BanDetails{}, err
	}

	const latestIncident = incidentSelect + `
WHERE decision_id = ?
ORDER BY id DESC
LIMIT 1
`
	incident, err := scanIncident(tx.QueryRowContext(ctx, latestIncident, id))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return model.BanDetails{}, err
	}

	if err == nil {
		details.Incident = &incident
	}

	return details, nil
}

// scanBanSummary reads one ban summary and converts stored timestamps to UTC.
func scanBanSummary(rows *sql.Rows) (model.BanSummary, error) {
	var item model.BanSummary
	d := &item.Decision
	var expires, changed int64

	err := rows.Scan(
		&d.ID, &d.IP, &d.Revision, &d.State, &expires,
		&item.State, &item.Enforcement, &item.Reason, &item.Rule, &item.RealmID, &changed,
	)
	if err != nil {
		return model.BanSummary{}, err
	}

	item.At = time.UnixMilli(changed).UTC()
	if item.State == "recorded" {
		item.RecordedID, item.Subject = d.ID, d.IP
		item.Decision = model.Decision{}
		return item, nil
	}

	item.Decision.ExpiresAt = time.UnixMilli(expires).UTC()

	return item, nil
}

// Review reads the selected record and its events in one SQLite snapshot.
func (s *Store) Review(ctx context.Context, id string, b query.Query, now time.Time) (model.Review, error) {
	var out model.Review
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback() // nolint:errcheck

	details, err := readDetails(ctx, tx, id, now)
	switch {
	case errors.Is(err, bans.ErrNotFound):
		incident, err := scanIncident(tx.QueryRowContext(ctx, incidentSelect+`
WHERE id = ?
    AND NOT EXISTS (
        SELECT 1
        FROM decisions
        WHERE id = incidents.decision_id
    )
`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return out, bans.ErrNotFound
		}
		if err != nil {
			return out, err
		}
		out.Recorded = &incident
	case err != nil:
		return out, err
	default:
		out.Ban = &details
	}

	out.Timeline, err = readActivity(ctx, tx, id, b, out.Recorded != nil)
	if err != nil {
		return out, err
	}
	return out, tx.Commit()
}
