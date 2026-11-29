package sqlite

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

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
INSERT INTO schema_migrations (version, applied_at) VALUES (?, 1)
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
