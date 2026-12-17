package sqlite

import (
	"context"
	"database/sql"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/application/ingestion"
)

// transaction implements both application transaction interfaces over one SQL transaction.
// Change flags request independent worker wakeups after a successful commit.
type transaction struct {
	// tx contains all observation, source, and decision changes until commit.
	tx *sql.Tx
	// enforcementChanged records whether the transaction modified source or decision state.
	enforcementChanged bool
	// notificationChanged records whether the transaction queued occurrence deliveries.
	notificationChanged bool
}

var (
	// Verify that transaction supports atomic observation ingestion.
	_ ingestion.Transaction = (*transaction)(nil)
	// Verify that transaction supports atomic ban mutations.
	_ bans.MutationTransaction = (*transaction)(nil)
)

// TransactObservation runs observation and detection in one transaction.
// Callback errors roll back all changes; committed work wakes its corresponding worker.
func (s *Store) TransactObservation(ctx context.Context, apply func(ingestion.Transaction) error) error {
	return s.transact(ctx, func(tx *transaction) error {
		return apply(tx)
	})
}

// TransactDecision runs ban source and decision mutations in one transaction.
// Callback errors roll back all changes; committed decision changes wake the worker.
func (s *Store) TransactDecision(ctx context.Context, apply func(bans.MutationTransaction) error) error {
	return s.transact(ctx, func(tx *transaction) error {
		return apply(tx)
	})
}

// transact shares the commit, rollback, and worker-notification lifecycle.
func (s *Store) transact(ctx context.Context, apply func(*transaction) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	defer func() { _ = tx.Rollback() }()

	state := &transaction{tx: tx}

	if err := apply(state); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return err
	}

	if state.enforcementChanged {
		wake(s.enforcementWakeup)
	}

	if state.notificationChanged {
		wake(s.notificationWakeup)
	}

	return nil
}

// commitDecision wakes the worker only after the new state is visible to readers.
func (s *Store) commitDecision(tx *sql.Tx) error {
	if err := tx.Commit(); err != nil {
		return err
	}

	wake(s.enforcementWakeup)

	return nil
}

// wake coalesces committed changes without blocking the writer.
func wake(wakeup chan struct{}) {
	select {
	case wakeup <- struct{}{}:
	default:
	}
}
