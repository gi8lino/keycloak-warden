// Package sqlite implements atomic security observations and durable action work.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	"github.com/gofrs/flock"
	_ "modernc.org/sqlite"
)

// Store owns one SQLite database and serializes state changes on one connection.
type Store struct {
	// db owns the single SQLite connection used for state changes.
	db *sql.DB
	// lock holds the canonical path ownership lock until the SQLite connection closes.
	lock *flock.Flock
	// inodeLock prevents another instance from opening the same database through a hard link.
	inodeLock *flock.Flock
	// enforcementWakeup signals committed changes to enforcement work or source expiries.
	enforcementWakeup chan struct{}
	// notificationWakeup signals committed notification queue changes.
	notificationWakeup chan struct{}
}

// Open opens or creates the database and runs embedded, versioned migrations.
func Open(ctx context.Context, path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("database path is required")
	}

	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(absolute), 0o700); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}

	file, err := os.OpenFile(absolute, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open database file: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, fmt.Errorf("close database file: %w", err)
	}

	// Resolve aliases before deriving the lock path so symlinks share the same ownership lock.
	canonical, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return nil, fmt.Errorf("resolve database symlinks: %w", err)
	}

	lock, inodeLock, err := lockDatabase(canonical)
	if err != nil {
		return nil, err
	}

	db, err := openDatabase(ctx, canonical)
	if err != nil {
		return nil, errors.Join(err, inodeLock.Close(), lock.Close())
	}

	return &Store{
		db:                 db,
		lock:               lock,
		inodeLock:          inodeLock,
		enforcementWakeup:  make(chan struct{}, 1),
		notificationWakeup: make(chan struct{}, 1),
	}, nil
}

// lockDatabase acquires both the canonical path and database inode ownership locks.
func lockDatabase(canonical string) (*flock.Flock, *flock.Flock, error) {
	lock := flock.New(canonical+".lock", flock.SetPermissions(0o600))
	acquired, err := lock.TryLock()
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("lock database %q: %w", canonical, err), lock.Close())
	}
	if !acquired {
		return nil, nil, errors.Join(fmt.Errorf("another instance owns database %q", canonical), lock.Close())
	}

	// Keep the path lock for compatibility with existing deployments. The database
	// inode lock also covers alternate hard-link names with different sidecars.
	inodeLock := flock.New(canonical, flock.SetPermissions(0o600))
	acquired, err = inodeLock.TryLock()
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("lock database inode %q: %w", canonical, err), inodeLock.Close(), lock.Close())
	}
	if !acquired {
		return nil, nil, errors.Join(fmt.Errorf("another instance owns database %q", canonical), inodeLock.Close(), lock.Close())
	}

	return lock, inodeLock, nil
}

// openDatabase initializes SQLite after the caller has acquired exclusive ownership.
func openDatabase(ctx context.Context, path string) (*sql.DB, error) {
	location := url.URL{Scheme: "file", Path: path}
	// Configure every connection, including replacements opened by database/sql.
	location.RawQuery = url.Values{
		"_pragma": {"busy_timeout(5000)", "foreign_keys(1)"},
	}.Encode()

	db, err := sql.Open("sqlite", location.String())
	if err != nil {
		return nil, fmt.Errorf("connect database: %w", err)
	}
	db.SetMaxOpenConns(1)

	// Enable incremental vacuum before creating any tables. Existing databases retain their mode.
	var pages int
	if err := db.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pages); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if pages == 0 {
		if _, err := db.ExecContext(ctx, "PRAGMA auto_vacuum = INCREMENTAL"); err != nil {
			return nil, errors.Join(fmt.Errorf("configure incremental vacuum: %w", err), db.Close())
		}
	}

	// WAL persists in the database and allows readers alongside a writer.
	if _, err := db.ExecContext(ctx, "PRAGMA journal_mode = WAL"); err != nil {
		return nil, errors.Join(fmt.Errorf("configure sqlite database: %w", err), db.Close())
	}

	if err := migrate(ctx, db); err != nil {
		return nil, errors.Join(fmt.Errorf("migrate sqlite database: %w", err), db.Close())
	}

	if _, err := db.ExecContext(ctx, "PRAGMA optimize = 0x10002"); err != nil {
		return nil, errors.Join(fmt.Errorf("optimize sqlite database: %w", err), db.Close())
	}

	return db, nil
}

// Ping confirms that the underlying store can answer a query.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// Close releases the database and ownership after HTTP listeners have stopped.
func (s *Store) Close() error { return errors.Join(s.db.Close(), s.inodeLock.Close(), s.lock.Close()) }

// EnforcementWakeup returns the channel signalling committed enforcement work or source expiry changes.
func (s *Store) EnforcementWakeup() <-chan struct{} { return s.enforcementWakeup }

// NotificationWakeup returns the channel signalling committed notification queue changes.
func (s *Store) NotificationWakeup() <-chan struct{} { return s.notificationWakeup }
