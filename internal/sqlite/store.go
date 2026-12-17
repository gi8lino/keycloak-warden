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
	"syscall"

	"github.com/gofrs/flock"
	_ "modernc.org/sqlite"
)

// Store owns one SQLite database and serializes state changes on one connection.
type Store struct {
	// db owns the single SQLite connection used for state changes.
	db *sql.DB
	// lock holds the canonical path ownership lock until the SQLite connection closes.
	lock *flock.Flock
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

	if err := ensureDatabaseFile(absolute); err != nil {
		return nil, err
	}

	// Resolve aliases before deriving the lock path so symlinks share ownership.
	canonical, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return nil, fmt.Errorf("resolve database symlinks: %w", err)
	}

	lock, err := lockDatabase(canonical)
	if err != nil {
		return nil, err
	}

	if err := validateDatabaseFile(canonical); err != nil {
		return nil, errors.Join(err, lock.Close())
	}

	db, err := openDatabase(ctx, canonical)
	if err != nil {
		return nil, errors.Join(err, lock.Close())
	}

	return &Store{
		db:                 db,
		lock:               lock,
		enforcementWakeup:  make(chan struct{}, 1),
		notificationWakeup: make(chan struct{}, 1),
	}, nil
}

// ensureDatabaseFile creates a missing file without opening an existing SQLite database.
func ensureDatabaseFile(path string) error {
	_, err := os.Stat(path)
	if err == nil {
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat database file: %w", err)
	}

	// Another instance may create the file between Stat and OpenFile.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("create database file: %w", err)
	}

	if err := file.Close(); err != nil {
		return fmt.Errorf("close database file: %w", err)
	}

	return nil
}

// lockDatabase acquires ownership using only the canonical sidecar lock file.
func lockDatabase(canonical string) (*flock.Flock, error) {
	// Locking the SQLite file itself can interfere with SQLite's native locks.
	lock := flock.New(canonical+".lock", flock.SetPermissions(0o600))

	acquired, err := lock.TryLock()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("lock database %q: %w", canonical, err), lock.Close())
	}

	if !acquired {
		return nil, errors.Join(fmt.Errorf("another instance owns database %q", canonical), lock.Close())
	}

	return lock, nil
}

// validateDatabaseFile rejects file aliases that cannot safely share SQLite's WAL sidecars.
func validateDatabaseFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat database file: %w", err)
	}

	if !info.Mode().IsRegular() {
		return fmt.Errorf("database %q must be a regular file", path)
	}

	// SQLite derives WAL and shared-memory filenames from the database path.
	// Reject hard links rather than trying to coordinate different WAL files.
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot determine link count for database %q", path)
	}
	if stat.Nlink != 1 {
		return fmt.Errorf("database %q must not have multiple hard links", path)
	}

	return nil
}

// openDatabase initializes SQLite after the caller has acquired exclusive ownership.
func openDatabase(ctx context.Context, path string) (*sql.DB, error) {
	location := url.URL{
		Scheme: "file",
		Path:   path,
	}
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
func (s *Store) Close() error { return errors.Join(s.db.Close(), s.lock.Close()) }

// EnforcementWakeup returns the channel signalling committed enforcement work or source expiry changes.
func (s *Store) EnforcementWakeup() <-chan struct{} { return s.enforcementWakeup }

// NotificationWakeup returns the channel signalling committed notification queue changes.
func (s *Store) NotificationWakeup() <-chan struct{} { return s.notificationWakeup }
