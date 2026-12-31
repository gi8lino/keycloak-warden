package sqlite

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testStore opens an isolated SQLite store and registers cleanup.
func testStore(t *testing.T) *Store {
	t.Helper()

	store, err := Open(t.Context(), filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	return store
}

func TestOpen(t *testing.T) {
	t.Parallel()

	t.Run("rejects an empty database path", func(t *testing.T) {
		t.Parallel()

		store, err := Open(t.Context(), "")
		require.ErrorContains(t, err, "database path is required")
		assert.Nil(t, store)
	})

	t.Run("rejects another store until the owner closes", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "state.db")
		first, err := Open(t.Context(), path)
		require.NoError(t, err)
		t.Cleanup(func() { _ = first.Close() })

		second, err := Open(t.Context(), path)
		require.ErrorContains(t, err, "another instance owns database")
		assert.Nil(t, second)
		require.NoError(t, first.Close())

		second, err = Open(t.Context(), path)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, second.Close()) })

		// A second Close on the old store must not affect the new owner's lock.
		require.NoError(t, first.Close())
		third, err := Open(t.Context(), path)
		require.ErrorContains(t, err, "another instance owns database")
		assert.Nil(t, third)
	})

	t.Run("rejects a symlink alias of the owned database", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		path := filepath.Join(root, "state.db")
		store, err := Open(t.Context(), path)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, store.Close()) })

		alias := filepath.Join(root, "alias.db")
		require.NoError(t, os.Symlink(path, alias))

		second, err := Open(t.Context(), alias)
		require.ErrorContains(t, err, "another instance owns database")
		assert.Nil(t, second)
	})

	t.Run("rejects a hard-link alias of the owned database", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		path := filepath.Join(root, "state.db")
		store, err := Open(t.Context(), path)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, store.Close()) })

		alias := filepath.Join(root, "alias.db")
		require.NoError(t, os.Link(path, alias))

		second, err := Open(t.Context(), alias)
		require.ErrorContains(t, err, "multiple hard links")
		assert.Nil(t, second)
		require.NoError(t, store.Ping(t.Context()))
	})

	t.Run("rejects hard-linked databases even without an active owner", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		path := filepath.Join(root, "state.db")
		alias := filepath.Join(root, "alias.db")
		require.NoError(t, os.WriteFile(path, nil, 0o600))
		require.NoError(t, os.Link(path, alias))

		store, err := Open(t.Context(), path)
		require.ErrorContains(t, err, "multiple hard links")
		assert.Nil(t, store)

		store, err = Open(t.Context(), alias)
		require.ErrorContains(t, err, "multiple hard links")
		assert.Nil(t, store)

		require.NoError(t, os.Remove(alias))
		store, err = Open(t.Context(), path)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, store.Close()) })
	})

	t.Run("allows independent database files", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		first, err := Open(t.Context(), filepath.Join(root, "first.db"))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, first.Close()) })

		second, err := Open(t.Context(), filepath.Join(root, "second.db"))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, second.Close()) })
	})

	t.Run("releases ownership after a failed migration", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "state.db")
		store, err := Open(t.Context(), path)
		require.NoError(t, err)
		futureVersion := latestMigrationVersion(t) + 1
		_, err = store.db.ExecContext(t.Context(), `
INSERT INTO schema_migrations (version, applied_at)
VALUES (?, 1)
`, futureVersion)
		require.NoError(t, err)
		require.NoError(t, store.Close())

		failed, err := Open(t.Context(), path)
		require.ErrorContains(t, err, "newer than supported")
		assert.Nil(t, failed)

		db, err := sql.Open("sqlite", path)
		require.NoError(t, err)
		_, err = db.ExecContext(t.Context(), "DELETE FROM schema_migrations WHERE version = ?", futureVersion)
		require.NoError(t, err)
		require.NoError(t, db.Close())

		store, err = Open(t.Context(), path)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, store.Close()) })
	})

	t.Run("releases ownership after canceled startup", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "state.db")
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		failed, err := Open(ctx, path)
		require.ErrorIs(t, err, context.Canceled)
		assert.Nil(t, failed)

		store, err := Open(t.Context(), path)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, store.Close()) })
	})

	t.Run("creates the database directory and retains the lock file", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "nested", "state.db")
		store, err := Open(t.Context(), path)
		require.NoError(t, err)
		require.NoError(t, store.Close())

		assert.FileExists(t, path)
		assert.FileExists(t, path+".lock")
	})
}

func TestConnectionReplacementPreservesPragmas(t *testing.T) {
	t.Parallel()

	store := testStore(t)
	store.db.SetMaxIdleConns(0)

	var foreignKeys, busyTimeout int
	require.NoError(t, store.db.QueryRowContext(t.Context(), "PRAGMA foreign_keys").Scan(&foreignKeys))
	require.Equal(t, 1, foreignKeys)
	require.NoError(t, store.db.QueryRowContext(t.Context(), "PRAGMA busy_timeout").Scan(&busyTimeout))
	require.Equal(t, 5000, busyTimeout)
}

func TestDatabaseFilenameEscapesQueryCharacters(t *testing.T) {
	t.Parallel()

	filename := filepath.Join(t.TempDir(), "state?mode=ro.db")
	store, err := Open(t.Context(), filename)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	var actual string
	require.NoError(t, store.db.QueryRowContext(t.Context(), `
SELECT file
FROM pragma_database_list
WHERE name = 'main'
`).Scan(&actual))
	canonical, err := filepath.EvalSymlinks(filename)
	require.NoError(t, err)
	require.Equal(t, canonical, actual)
}

// TestConnectionConfiguration verifies the WAL and single-connection policy.
func TestConnectionConfiguration(t *testing.T) {
	t.Parallel()

	store := testStore(t)

	var journalMode string
	require.NoError(t, store.db.QueryRowContext(t.Context(), "PRAGMA journal_mode").Scan(&journalMode))
	require.Equal(t, "wal", journalMode)
	require.Equal(t, 1, store.db.Stats().MaxOpenConnections)
}

func TestDatabaseOwnership(t *testing.T) {
	const childPath = "WARDEN_TEST_LOCK_OWNER_PATH"
	if path := os.Getenv(childPath); path != "" {
		store, err := Open(t.Context(), path)
		require.NoError(t, err)
		defer func() { _ = store.Close() }()

		fmt.Println("locked")
		time.Sleep(time.Minute)
		return
	}

	t.Parallel()

	path := filepath.Join(t.TempDir(), "state.db")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDatabaseOwnership$")
	cmd.Env = append(os.Environ(), childPath+"="+path)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})

	ready := bufio.NewScanner(stdout)
	require.True(t, ready.Scan())
	require.Equal(t, "locked", ready.Text())

	store, err := Open(ctx, path)
	require.ErrorContains(t, err, "another instance owns database")
	assert.Nil(t, store)

	require.NoError(t, cmd.Process.Kill())
	require.Error(t, cmd.Wait())

	store, err = Open(t.Context(), path)
	require.NoError(t, err)
	require.NoError(t, store.Close())

	store, err = Open(t.Context(), path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
}

func TestSchema(t *testing.T) {
	t.Parallel()

	t.Run("creates failure generation column", func(t *testing.T) {
		t.Parallel()

		db := testStore(t).db

		var exists bool
		err := db.QueryRowContext(t.Context(), `
SELECT EXISTS (
    SELECT 1
    FROM pragma_table_info('decisions')
    WHERE name = 'failure_generation'
)
`).Scan(&exists)

		require.NoError(t, err)
		assert.True(t, exists)
	})

	t.Run("omits aggregate failure count but preserves observation generation", func(t *testing.T) {
		t.Parallel()

		db := testStore(t).db
		var count int
		err := db.QueryRowContext(t.Context(), `
SELECT COUNT(*)
FROM pragma_table_info('decisions')
WHERE name = 'failures'
`).Scan(&count)
		require.NoError(t, err)
		assert.Zero(t, count)

		err = db.QueryRowContext(t.Context(), `
SELECT COUNT(*)
FROM pragma_table_info('decisions')
WHERE name = 'failure_generation'
`).Scan(&count)
		require.NoError(t, err)
		assert.Equal(t, 1, count)

		err = db.QueryRowContext(t.Context(), `
SELECT COUNT(*)
FROM sqlite_master
WHERE type = 'table'
    AND name = 'event_observations'
`).Scan(&count)
		require.NoError(t, err)
		assert.Equal(t, 1, count)
	})

	t.Run("defines the desired state as constrained text", func(t *testing.T) {
		t.Parallel()

		db := testStore(t).db
		var columnType, defaultValue string
		err := db.QueryRowContext(t.Context(), `
SELECT type, dflt_value
FROM pragma_table_info('decisions')
WHERE name = 'state'
`).Scan(&columnType, &defaultValue)

		require.NoError(t, err)
		assert.Equal(t, "TEXT", columnType)
		assert.Equal(t, "'unbanned'", defaultValue)

		var oldColumnCount int
		err = db.QueryRowContext(t.Context(), `
SELECT COUNT(*)
FROM pragma_table_info('decisions')
WHERE name = 'active'
`).Scan(&oldColumnCount)

		require.NoError(t, err)
		assert.Zero(t, oldColumnCount)
	})

	t.Run("rejects unsupported decision state values", func(t *testing.T) {
		t.Parallel()

		db := testStore(t).db
		_, err := db.ExecContext(t.Context(), `
INSERT INTO decisions (
    ip,
    id,
    revision,
    state,
    expires
)
VALUES (
    '192.0.2.80',
    'invalid-state',
    0,
    'invalid',
    0
)
`)

		require.ErrorContains(t, err, "CHECK constraint failed")
	})

	t.Run("defaults new decisions to unbanned", func(t *testing.T) {
		t.Parallel()

		db := testStore(t).db
		_, err := db.ExecContext(t.Context(), `
INSERT INTO decisions (
    ip,
    id,
    revision,
    expires
)
VALUES (
    '192.0.2.81',
    'default-state',
    0,
    0
)
`)
		require.NoError(t, err)

		var state string
		err = db.QueryRowContext(t.Context(), `
SELECT state
FROM decisions
WHERE ip = '192.0.2.81'
`).Scan(&state)

		require.NoError(t, err)
		assert.Equal(t, "unbanned", state)
	})

	t.Run("indexes decision state and expiry", func(t *testing.T) {
		t.Parallel()

		db := testStore(t).db
		rows, err := db.QueryContext(t.Context(), `
SELECT name
FROM pragma_index_info('expiry')
ORDER BY seqno
`)
		require.NoError(t, err)
		defer rows.Close() // nolint:errcheck

		var columns []string
		for rows.Next() {
			var name string
			require.NoError(t, rows.Scan(&name))

			columns = append(columns, name)
		}

		require.NoError(t, rows.Err())
		assert.Equal(t, []string{"state", "expires"}, columns)
	})

	t.Run("creates ban sources table", func(t *testing.T) {
		t.Parallel()

		db := testStore(t).db

		var exists bool
		err := db.QueryRowContext(t.Context(), `
SELECT EXISTS (
    SELECT 1
    FROM sqlite_master
    WHERE type = 'table'
        AND name = 'ban_sources'
)
`).Scan(&exists)

		require.NoError(t, err)
		assert.True(t, exists)
	})
}
