package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/detection"
	"github.com/gi8lino/keycloak-warden/internal/application/query"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// DestinationHealth aggregates all current revisions, not just one overview page.
func (s *Store) DestinationHealth(ctx context.Context) ([]model.DestinationHealth, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT
    h.destination,
    SUM(h.status = 'pending'),
    SUM(h.status = 'retrying'),
    SUM(h.status = 'exhausted'),
    SUM(d.state = 'unbanned' AND h.status IN ('retrying', 'exhausted')),
    SUM(d.state = 'unbanned' AND h.status = 'exhausted'),
    SUM(h.status = 'delivered')
FROM delivery_history h
JOIN deliveries d ON d.ip = h.ip
    AND d.destination = h.destination
    AND d.revision = h.revision
GROUP BY h.destination
ORDER BY 6 DESC, 5 DESC, 4 DESC, 3 DESC, h.destination
`)
	if err != nil {
		return nil, err
	}

	defer rows.Close() // nolint:errcheck

	result := []model.DestinationHealth{}
	for rows.Next() {
		var item model.DestinationHealth

		if err := rows.Scan(
			&item.Destination,
			&item.Pending,
			&item.Retrying,
			&item.Exhausted,
			&item.FailedUnbans,
			&item.ExhaustedUnbans,
			&item.Delivered,
		); err != nil {
			return nil, err
		}

		result = append(result, item)
	}

	return result, rows.Err()
}

// Incidents pages through named detection rule threshold hits.
func (s *Store) Incidents(ctx context.Context, filter detection.IncidentQuery) (model.IncidentPage, error) {
	result := model.IncidentPage{Items: []model.Incident{}}

	rows, err := s.db.QueryContext(
		ctx,
		`
`+incidentSelect+`WHERE (? = '' OR id < ?)
    AND (? = '' OR rule = ?)
    AND (? = '' OR event_kind = ?)
ORDER BY id DESC
LIMIT ?
`,
		filter.BeforeID,
		filter.BeforeID,
		filter.Rule,
		filter.Rule,
		filter.Kind,
		filter.Kind,
		query.PageSize+1,
	)
	if err != nil {
		return result, err
	}

	defer rows.Close() // nolint:errcheck

	for rows.Next() {
		if len(result.Items) == query.PageSize {
			result.NextBeforeID = result.Items[len(result.Items)-1].ID
			break
		}

		item, err := scanIncident(rows)
		if err != nil {
			return result, err
		}
		result.Items = append(result.Items, item)
	}

	return result, rows.Err()
}

// incidentSelect keeps the directory and incident browser on the same field list.
const incidentSelect = `SELECT
    id,
    rule,
    source,
    event_id,
    event_kind,
    event_type,
    realm_id,
    actor_realm_id,
    user_id,
    client_id,
    ip,
    event_error,
    operation_type,
    resource_type,
    resource_path,
    event_at,
    observed_at,
    count,
    threshold,
    ban_until,
    ban_destinations,
    observe_only,
    group_by,
    group_key,
    group_identity_realm,
    distinct_by,
    window,
    effective_ban_until,
    decision_id,
    decision_revision
FROM incidents
`

// scanIncident decodes the stored incident and its optional deadlines.
func scanIncident(rows interface{ Scan(...any) error }) (model.Incident, error) {
	var item model.Incident
	var eventAt, at int64
	var until, effectiveUntil sql.NullInt64
	var banDestinations string

	if err := rows.Scan(
		&item.ID,
		&item.Rule,
		&item.Source,
		&item.EventID,
		&item.EventKind,
		&item.EventType,
		&item.RealmID,
		&item.ActorRealmID,
		&item.UserID,
		&item.ClientID,
		&item.IP,
		&item.Error,
		&item.OperationType,
		&item.ResourceType,
		&item.ResourcePath,
		&eventAt,
		&at,
		&item.Count,
		&item.Threshold,
		&until,
		&banDestinations,
		&item.ObserveOnly,
		&item.GroupBy,
		&item.GroupKey,
		&item.IdentityRealm,
		&item.Distinct,
		&item.Window,
		&effectiveUntil,
		&item.DecisionID,
		&item.DecisionRevision,
	); err != nil {
		return item, err
	}

	item.EventAt = time.UnixMilli(eventAt).UTC()
	item.At = time.UnixMilli(at).UTC()

	if err := json.Unmarshal([]byte(banDestinations), &item.BanDestinations); err != nil {
		return item, err
	}

	item.BanUntil = optionalTime(until)
	item.EffectiveBanUntil = optionalTime(effectiveUntil)
	return item, nil
}
