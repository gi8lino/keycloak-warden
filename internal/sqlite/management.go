package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/overview"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// decisionStatusSQL calculates lifecycle and delivery status for both list and detail reads.
const decisionStatusSQL = ` CASE WHEN d.state='banned' AND d.expires>?1 THEN 'active'
      WHEN d.state='banned' OR r.cause='expiry' THEN 'expired' ELSE 'released' END AS lifecycle,
 (SELECT CASE max(CASE h.status WHEN 'exhausted' THEN 4 WHEN 'retrying' THEN 3
 WHEN 'pending' THEN 2 WHEN 'delivered' THEN 1 ELSE 0 END)
 WHEN 4 THEN 'exhausted' WHEN 3 THEN 'retrying' WHEN 2 THEN 'pending'
 WHEN 1 THEN 'delivered' ELSE 'unknown' END
 FROM deliveries t LEFT JOIN delivery_history h USING(ip,destination,revision) WHERE t.ip=d.ip) AS enforcement`

// ManagedBans selects one page and its latest rule labels in one query.
func (s *Store) ManagedBans(ctx context.Context, f model.BanFilter, id string, b overview.Query, now time.Time) (model.BanPage, error) {
	out := model.BanPage{Page: b.Page, Items: []model.BanSummary{}}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback() // nolint:errcheck

	rows, err := tx.QueryContext(ctx, `
WITH directory AS (
 SELECT d.id,d.ip,d.revision,d.state,d.expires,r.changed_at,
 `+decisionStatusSQL+`,
 coalesce((SELECT substr(reason,1,512) FROM source_changes WHERE ip=d.ip AND reason<>'' ORDER BY id DESC LIMIT 1),'') AS reason
 FROM decisions d LEFT JOIN decision_revisions r ON r.ip=d.ip AND r.revision=d.revision
 WHERE (?2='' OR d.id=?2)
 AND (?3='' OR EXISTS(SELECT 1 FROM source_changes WHERE ip=d.ip AND kind=?3))
 AND (?4='' OR EXISTS(SELECT 1 FROM deliveries WHERE ip=d.ip AND destination=?4))
 AND (?5='' OR instr(lower(d.ip),lower(?5)) OR EXISTS(
 SELECT 1 FROM source_changes WHERE ip=d.ip AND instr(lower(reason),lower(?5)))
 OR EXISTS(SELECT 1 FROM incidents WHERE decision_id=d.id AND
 (instr(lower(rule),lower(?5)) OR instr(lower(realm_id),lower(?5)) OR instr(lower(client_id),lower(?5)) OR instr(lower(user_id),lower(?5)))))
)
SELECT d.id,d.ip,d.revision,d.state,d.expires,lifecycle,enforcement,reason,
 coalesce(i.rule,''),coalesce(i.realm_id,'')
FROM directory d LEFT JOIN incidents i ON i.id=(
 SELECT id FROM incidents WHERE decision_id=d.id ORDER BY id DESC LIMIT 1
)
WHERE (?6='all' OR lifecycle=?6) AND (?7='' OR enforcement=?7)
ORDER BY d.changed_at DESC,d.id DESC LIMIT ?8 OFFSET ?9`, now.UnixMilli(), id, f.Source, f.Destination, f.Search, f.State, f.Enforcement, b.Limit+1, b.Offset)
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

	record, err := readBan(ctx, tx, id, now)
	if err != nil {
		return model.BanDetails{}, err
	}

	const statusQuery = `SELECT ` + decisionStatusSQL + `
 FROM decisions d LEFT JOIN decision_revisions r ON r.ip=d.ip AND r.revision=d.revision
 WHERE d.id=?2`
	details := model.BanDetails{Record: record}
	err = tx.QueryRowContext(ctx, statusQuery, now.UnixMilli(), id).Scan(&details.State, &details.Enforcement)
	if err != nil {
		return model.BanDetails{}, err
	}

	const latestIncident = incidentSelect + " WHERE decision_id=? ORDER BY id DESC LIMIT 1"
	incident, err := scanIncident(tx.QueryRowContext(ctx, latestIncident, id))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return model.BanDetails{}, err
	}

	if err == nil {
		details.Incident = &incident
	}

	return details, tx.Commit()
}

// scanBanSummary reads one ban summary and converts stored timestamps to UTC.
func scanBanSummary(rows *sql.Rows) (model.BanSummary, error) {
	var item model.BanSummary
	d := &item.Decision
	var expires int64

	err := rows.Scan(
		&d.ID, &d.IP, &d.Revision, &d.State, &expires,
		&item.State, &item.Enforcement, &item.Reason, &item.Rule, &item.RealmID,
	)
	if err != nil {
		return model.BanSummary{}, err
	}

	item.Decision.ExpiresAt = time.UnixMilli(expires).UTC()

	return item, nil
}
