package sqlite

import (
	"context"
	"database/sql"
	"fmt"
)

// configureResolved records the startup policy used when admitting new subscriptions.
func configureResolved(ctx context.Context, tx *sql.Tx, names []string) error {
	if _, err := tx.ExecContext(ctx, `
UPDATE notification_identities
SET send_resolved = 0
WHERE send_resolved <> 0
`); err != nil {
		return err
	}

	for _, name := range names {
		result, err := tx.ExecContext(ctx, `
UPDATE notification_identities
SET send_resolved = 1
WHERE name = ?
`, name)
		if err != nil {
			return err
		}

		count, err := result.RowsAffected()
		if err != nil {
			return err
		}

		if count != 1 {
			return fmt.Errorf("unknown resolved notification destination %q", name)
		}
	}
	return nil
}

// RememberExpiryRecipients adds the eligible recipients of an admitted occurrence.
// Subscriptions belong to the effective ban, not an individual source or revision.
func (t *transaction) RememberExpiryRecipients(ctx context.Context, ip string, targets, recipients []string) error {
	for _, target := range targets {
		for _, recipient := range recipients {
			if _, err := t.tx.ExecContext(ctx, `
INSERT INTO expiry_recipients (ip, destination, recipient)
SELECT d.ip, d.destination, n.name
FROM deliveries AS d, notification_identities AS n
WHERE d.ip = ? AND d.destination = ? AND d.state = 'banned'
    AND n.name = ? AND n.send_resolved = 1
ON CONFLICT (ip, destination, recipient) DO NOTHING
`, ip, target, recipient); err != nil {
				return err
			}
		}
	}
	return nil
}

// TakeExpiryRecipients consumes a destination's subscriptions within the release transaction.
func (t *transaction) TakeExpiryRecipients(ctx context.Context, ip, destination string) ([]string, error) {
	rows, err := t.tx.QueryContext(ctx, `
SELECT recipient
FROM expiry_recipients
WHERE ip = ?
    AND destination = ?
ORDER BY recipient
`, ip, destination)
	if err != nil {
		return nil, err
	}

	var recipients []string
	for rows.Next() {
		var recipient string

		if err := rows.Scan(&recipient); err != nil {
			_ = rows.Close()
			return nil, err
		}

		recipients = append(recipients, recipient)
	}

	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}

	if err := rows.Close(); err != nil {
		return nil, err
	}

	if len(recipients) > 0 {
		if _, err := t.tx.ExecContext(ctx, `
DELETE FROM expiry_recipients
WHERE ip = ?
    AND destination = ?
`, ip, destination); err != nil {
			return nil, err
		}
	}
	return recipients, nil
}
