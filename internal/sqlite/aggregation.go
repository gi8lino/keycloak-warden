package sqlite

import (
	"context"
	"strings"

	"github.com/gi8lino/keycloak-warden/internal/application/detection"
)

// CountMatches counts observations matching the supplied criteria.
func (t *transaction) CountMatches(ctx context.Context, criteria detection.MatchQuery) (int, error) {
	query, args := matchQuery(criteria)

	var count int
	err := t.tx.QueryRowContext(ctx, query, args...).Scan(&count)

	return count, err
}

// matchQuery builds a parameterized count for a validated rule and matching event.
func matchQuery(criteria detection.MatchQuery) (string, []any) {
	// Use an exclusive lower and inclusive upper receive-time boundary.
	where := []string{"received > ?", "received <= ?", "source = ?", "event_kind = ?"}
	args := []any{criteria.Since.UnixMilli(), criteria.Through.UnixMilli(), criteria.Source, criteria.Kind}
	appendSelector := func(column string, values []string) {
		if len(values) == 0 {
			return
		}

		where = append(where, column+" IN ("+strings.TrimSuffix(strings.Repeat("?, ", len(values)), ", ")+")")

		for _, value := range values {
			args = append(args, value)
		}
	}
	appendSelector("event_type", criteria.Events)
	appendSelector("operation_type", criteria.Operations)
	appendSelector("resource_type", criteria.Resources)

	if criteria.SuccessOnly {
		where = append(where, "event_error = ''")
	}

	where, args = appendGroupFilter(where, args, criteria)

	// Do not turn observations collected from protected addresses into future bans.
	if criteria.EligibleOnly {
		where = append(where, "ban_eligible = 1")
	}

	where, args = appendGenerationFilter(where, args, criteria)

	if criteria.ExcludeEventID != "" {
		where = append(where, "event_id <> ?")
		args = append(args, criteria.ExcludeEventID)
	}

	projection, where := distinctProjection(where, criteria)

	query := `
SELECT COUNT(*)
FROM (
    SELECT ` + projection + `
    FROM event_observations
    WHERE ` + strings.Join(where, "\n        AND ") + `
)
`

	return query, args
}

// appendGroupFilter scopes the count to the rule's selected grouping key.
func appendGroupFilter(where []string, args []any, criteria detection.MatchQuery) ([]string, []any) {
	key, realm := criteria.Key, criteria.IdentityRealm
	switch criteria.GroupBy {
	case detection.GroupUser:
		where = append(where, "user_id = ?", "identity_realm = ?")
		args = append(args, key, realm)
	case detection.GroupRealm:
		where = append(where, "realm_id = ?")
		args = append(args, key)
	default:
		where = append(where, "ip = ?")
		args = append(args, key)
	}

	return where, args
}

// appendGenerationFilter excludes observations from before manual releases.
func appendGenerationFilter(where []string, args []any, criteria detection.MatchQuery) ([]string, []any) {
	// Manual release resets ban counting without deleting replay-protection observations.
	if criteria.CurrentGeneration {
		where = append(where, `generation >= COALESCE((
            SELECT release_generation
            FROM decisions
            WHERE ip = ?
        ), 0)`)
		args = append(args, criteria.Key)
		if criteria.Destination != "" {
			where = append(where, `generation >= COALESCE((SELECT generation FROM ban_generations WHERE ip = ? AND destination = ?), 0)`)
			args = append(args, criteria.Key, criteria.Destination)
		}
	}

	return where, args
}

// distinctProjection selects the counted columns and excludes missing identities.
func distinctProjection(where []string, criteria detection.MatchQuery) (string, []string) {
	projection := "1"
	switch criteria.Distinct {
	case detection.GroupIP:
		projection = "DISTINCT ip"
		where = append(where, "ip <> ''")
	case detection.GroupUser:
		// Count realm-scoped identities, not globally unique user IDs.
		projection = "DISTINCT identity_realm, user_id"
		where = append(where, "identity_realm <> ''", "user_id <> ''")
	}

	return projection, where
}
