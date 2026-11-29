package sqlite

import (
	"database/sql"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigrate(t *testing.T) {
	t.Parallel()

	t.Run("applies every embedded migration exactly once", func(t *testing.T) {
		t.Parallel()

		db := baselineDatabase(t)
		planned, err := planMigrations(migrationFiles)
		require.NoError(t, err)
		require.NoError(t, migrate(t.Context(), db))

		_, err = db.ExecContext(t.Context(), "UPDATE schema_migrations SET applied_at = 1")
		require.NoError(t, err)

		before := migrationHistory(t, db)
		require.Len(t, before, len(planned))
		for _, item := range planned {
			assert.Contains(t, before, item.version)
		}

		require.NoError(t, migrate(t.Context(), db))
		assert.Equal(t, before, migrationHistory(t, db))
	})

	t.Run("preserves migration history across reopen", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "state.db")
		store, err := Open(t.Context(), path)
		require.NoError(t, err)
		_, err = store.db.ExecContext(t.Context(), "UPDATE schema_migrations SET applied_at = 1")
		require.NoError(t, err)

		before := migrationHistory(t, store.db)
		require.NoError(t, store.Close())

		store, err = Open(t.Context(), path)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, store.Close()) })

		assert.Equal(t, before, migrationHistory(t, store.db))
	})

	t.Run("rolls back schema and history together", func(t *testing.T) {
		t.Parallel()

		db := baselineDatabase(t)
		files := fstest.MapFS{
			"migrations/0001_first.sql":  {Data: []byte("CREATE TABLE first (id INTEGER);")},
			"migrations/0002_broken.sql": {Data: []byte("INVALID SQL")},
		}

		require.Error(t, migrateFrom(t.Context(), db, files))

		var count int
		require.NoError(t, db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'").Scan(&count))
		assert.Zero(t, count)
	})

	t.Run("rejects duplicate versions without changing the database", func(t *testing.T) {
		t.Parallel()

		db := baselineDatabase(t)
		files := fstest.MapFS{
			"migrations/0001_first.sql":  {Data: []byte("CREATE TABLE first (id INTEGER);")},
			"migrations/0001_second.sql": {Data: []byte("CREATE TABLE second (id INTEGER);")},
		}

		require.ErrorContains(t, migrateFrom(t.Context(), db, files), "duplicate migration")

		var count int
		require.NoError(t, db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'").Scan(&count))
		assert.Zero(t, count)
	})

	t.Run("rejects a newer schema", func(t *testing.T) {
		t.Parallel()

		db := baselineDatabase(t)
		require.NoError(t, migrate(t.Context(), db))
		_, err := db.ExecContext(t.Context(), `
INSERT INTO schema_migrations (version, applied_at)
SELECT MAX(version) + 1, 1 FROM schema_migrations
`)
		require.NoError(t, err)
		require.ErrorContains(t, migrate(t.Context(), db), "newer than supported")
	})
}

// latestMigrationVersion returns the latest supported embedded migration version.
func latestMigrationVersion(t *testing.T) int {
	t.Helper()

	planned, err := planMigrations(migrationFiles)
	require.NoError(t, err)

	return planned[len(planned)-1].version
}

// migrationHistory reads the recorded migration versions and timestamps.
func migrationHistory(t *testing.T, db *sql.DB) map[int]int64 {
	t.Helper()

	rows, err := db.QueryContext(t.Context(), "SELECT version, applied_at FROM schema_migrations")
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()

	history := make(map[int]int64)
	for rows.Next() {
		var version int
		var appliedAt int64
		require.NoError(t, rows.Scan(&version, &appliedAt))
		history[version] = appliedAt
	}
	require.NoError(t, rows.Err())

	return history
}
