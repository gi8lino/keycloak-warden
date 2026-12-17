package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"
	"uuid"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// EnsureDecision creates a stable UUIDv7 identity before attaching ban sources.
func (t *transaction) EnsureDecision(ctx context.Context, ip string) error {
	_, err := t.tx.ExecContext(
		ctx,
		`
INSERT INTO decisions (
    ip,
    id,
    revision,
    state,
    expires
)
VALUES (
    ?,
    ?,
    0,
    ?,
    0
)
ON CONFLICT (ip) DO NOTHING
`,
		ip,
		uuid.NewV7().String(),
		model.DecisionUnbanned,
	)

	return err
}

// Decision reads the materialized current state for a given IP.
func (t *transaction) Decision(ctx context.Context, ip string) (model.Decision, error) {
	return readDecisionByIP(ctx, t.tx, ip)
}

// SaveDecision persists a decision, its revision history and destination deliveries.
// Only destinations with changed desired state receive new work.
func (t *transaction) SaveDecision(
	ctx context.Context,
	decision model.Decision,
	sources []model.Source,
	cause model.ChangeCause,
	updates map[string]model.Decision,
) error {
	t.enforcementChanged = true

	if _, err := t.tx.ExecContext(
		ctx,
		`
UPDATE decisions
SET
    revision = ?,
    state = ?,
    expires = ?
WHERE ip = ?
`,
		decision.Revision,
		decision.State,
		decision.ExpiresAt.UnixMilli(),
		decision.IP,
	); err != nil {
		return err
	}
	// Record the source snapshot used for this revision.
	if sources == nil {
		sources = []model.Source{}
	}

	snapshot, err := json.Marshal(sources)
	if err != nil {
		return err
	}

	if _, err := t.tx.ExecContext(
		ctx,
		`
INSERT INTO decision_revisions (
    ip,
    revision,
    state,
    expires,
    changed_at,
    sources_json,
    cause
)
VALUES (
    ?,
    ?,
    ?,
    ?,
    ?,
    ?,
    ?
)
`,
		decision.IP,
		decision.Revision,
		decision.State,
		decision.ExpiresAt.UnixMilli(),
		time.Now().UTC().UnixMilli(),
		string(snapshot),
		cause,
	); err != nil {
		return err
	}

	for _, name := range slices.Sorted(maps.Keys(updates)) {
		desired := updates[name]

		if _, err := t.tx.ExecContext(ctx, `
INSERT INTO deliveries (ip, destination, revision, state, expires)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (ip, destination) DO UPDATE SET
    revision = excluded.revision,
    state = excluded.state,
    expires = excluded.expires,
    retry_at = 0
`, desired.IP, name, desired.Revision, desired.State, desired.ExpiresAt.UnixMilli()); err != nil {
			return err
		}

		if err := syncDeliveryHistory(ctx, t.tx, name, desired); err != nil {
			return err
		}
	}

	return nil
}

// DestinationDecisions reads independently persisted desired states for an IP.
func (t *transaction) DestinationDecisions(ctx context.Context, ip string) (map[string]model.Decision, error) {
	rows, err := t.tx.QueryContext(ctx, `
SELECT d.id, q.destination, q.revision, q.state, q.expires
FROM deliveries q JOIN decisions d USING (ip)
WHERE q.ip = ?
`, ip)
	if err != nil {
		return nil, err
	}

	defer rows.Close() // nolint:errcheck

	result := make(map[string]model.Decision)
	for rows.Next() {
		var name string
		var decision model.Decision
		var expires int64

		if err := rows.Scan(&decision.ID, &name, &decision.Revision, &decision.State, &expires); err != nil {
			return nil, err
		}

		decision.IP = ip
		decision.ExpiresAt = time.UnixMilli(expires).UTC()
		result[name] = decision
	}

	return result, rows.Err()
}

// readDecisionByIP loads the current materialized decision within the transaction.
func readDecisionByIP(ctx context.Context, tx *sql.Tx, ip string) (model.Decision, error) {
	var result model.Decision
	var expires int64

	err := tx.QueryRowContext(
		ctx,
		`
SELECT
    id,
    revision,
    state,
    expires
FROM decisions
WHERE ip = ?
`,
		ip,
	).Scan(&result.ID, &result.Revision, &result.State, &expires)
	if err != nil {
		return model.Decision{}, err
	}

	result.IP = ip
	result.ExpiresAt = time.UnixMilli(expires).UTC()

	return result, nil
}

// DecisionByID reads the current decision identified by its stable ID.
func (t *transaction) DecisionByID(ctx context.Context, id string) (model.Decision, error) {
	decision, err := readDecision(ctx, t.tx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Decision{}, bans.ErrNotFound
	}

	return decision, err
}
