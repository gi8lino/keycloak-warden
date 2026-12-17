package sqlite

import (
	"context"
	"database/sql"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// ListActivePage reads a bounded set of active decisions and related details in one snapshot.
func (s *Store) ListActivePage(ctx context.Context, now time.Time, after string) (model.ActiveBanPage, error) {
	page := model.ActiveBanPage{Items: []model.Record{}}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return page, err
	}

	defer tx.Rollback() // nolint:errcheck

	if err := readActivePage(ctx, tx, now, after, &page); err != nil {
		return page, err
	}

	// All related queries stay inside the same transaction and bounded page.
	for i := range page.Items {
		record := &page.Items[i]

		record.Sources, err = readBanSources(ctx, tx, record.Decision.IP, now)
		if err != nil {
			return page, err
		}

		record.Deliveries, err = readDeliveries(ctx, tx, record.Decision.IP)
		if err != nil {
			return page, err
		}
	}
	return page, tx.Commit()
}

// readActivePage loads bounded decisions and detects whether another page exists.
func readActivePage(ctx context.Context, tx *sql.Tx, now time.Time, after string, page *model.ActiveBanPage) error {
	rows, err := tx.QueryContext(ctx, `
SELECT id, revision, ip, state, expires
FROM decisions
WHERE state = 'banned' AND expires > ? AND ip > ?
ORDER BY ip
LIMIT ?
`, now.UnixMilli(), after, bans.ActivePageSize+1)
	if err != nil {
		return err
	}

	for rows.Next() {
		if len(page.Items) == bans.ActivePageSize {
			page.NextAfterIP = page.Items[len(page.Items)-1].Decision.IP
			break
		}
		var record model.Record
		var expires int64

		if err := rows.Scan(&record.Decision.ID, &record.Decision.Revision, &record.Decision.IP, &record.Decision.State, &expires); err != nil {
			_ = rows.Close()
			return err
		}

		record.Decision.ExpiresAt = time.UnixMilli(expires).UTC()
		page.Items = append(page.Items, record)
	}

	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}

	if err := rows.Close(); err != nil {
		return err
	}

	return nil
}
