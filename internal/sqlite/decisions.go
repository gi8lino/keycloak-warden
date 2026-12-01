package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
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
// Unchanged revisions can still synchronize destination ownership.
func (t *transaction) SaveDecision(
	ctx context.Context,
	previous, decision model.Decision,
	sources []model.Source,
	cause model.ChangeCause,
	changed bool,
	targets []string,
) error {
	if changed {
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
	}

	// A fully acknowledged release no longer owns a destination, whereas an
	// unacknowledged release must remain queued until accepted externally.
	if _, err := t.tx.ExecContext(
		ctx,
		`
DELETE FROM deliveries
WHERE ip = ?
    AND acknowledged = ?
    AND ? = 1
`,
		decision.IP,
		previous.Revision,
		previous.State == model.DecisionUnbanned,
	); err != nil {
		return err
	}

	for _, name := range targets {
		if _, err := t.tx.ExecContext(
			ctx,
			`
INSERT INTO deliveries (ip, destination)
VALUES (?, ?)
ON CONFLICT (ip, destination) DO NOTHING
`,
			decision.IP,
			name,
		); err != nil {
			return err
		}
	}

	return syncDeliveryHistory(ctx, t.tx, decision)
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
