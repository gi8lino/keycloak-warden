package sqlite

import (
	"database/sql"
	"io/fs"
	"path"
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
		require.NoError(t, db.QueryRowContext(t.Context(), `
SELECT COUNT(*)
FROM sqlite_master
WHERE type = 'table'
`).Scan(&count))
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
		require.NoError(t, db.QueryRowContext(t.Context(), `
SELECT COUNT(*)
FROM sqlite_master
WHERE type = 'table'
`).Scan(&count))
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

// baselineFixture returns historical migrations for exercising baseline upgrades.
func baselineFixture() fstest.MapFS {
	return fstest.MapFS{
		"migrations/0001_initial.sql": {Data: []byte(`
CREATE TABLE samples (
    id INTEGER PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT INTO samples (id, value)
VALUES (1, 'first');
`)},
		"migrations/0002_index.sql": {Data: []byte(`
CREATE INDEX samples_by_value ON samples (value);
`)},
	}
}

// replacementFixture returns the equivalent baseline plus a later migration.
func replacementFixture() fstest.MapFS {
	return fstest.MapFS{
		"migrations/0003_baseline.sql": {Data: []byte(`
-- Consolidated schema and initial rows.
` + baselineMarker + `2
CREATE TABLE samples (id INTEGER PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO samples (id, value) VALUES (1, 'first');
CREATE INDEX samples_by_value ON samples(value);
`)},
		"migrations/0004_extra.sql": {Data: []byte(`
CREATE TABLE extra (
    id INTEGER PRIMARY KEY
);
`)},
	}
}

// baselineDatabase opens a single-connection SQLite test database.
func baselineDatabase(t *testing.T) *sql.DB {
	t.Helper()

	db, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err)

	db.SetMaxOpenConns(1)
	_, err = db.ExecContext(t.Context(), "PRAGMA foreign_keys = ON")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })

	return db
}

func TestMigrationBaseline(t *testing.T) {
	t.Parallel()

	t.Run("fresh database applies consolidated baseline and later migration", func(t *testing.T) {
		t.Parallel()

		db := baselineDatabase(t)
		require.NoError(t, migrateFrom(t.Context(), db, replacementFixture()))

		var value string
		require.NoError(t, db.QueryRowContext(t.Context(), "SELECT value FROM samples WHERE id = 1").Scan(&value))
		assert.Equal(t, "first", value)

		var count int
		require.NoError(t, db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM schema_migrations").Scan(&count))
		assert.Equal(t, 2, count) // versions 3 and 4
	})

	t.Run("existing database skips baseline SQL but preserves its records", func(t *testing.T) {
		t.Parallel()

		db := baselineDatabase(t)
		require.NoError(t, migrateFrom(t.Context(), db, baselineFixture()))

		_, err := db.ExecContext(t.Context(), "INSERT INTO samples (id, value) VALUES (2, 'live data')")
		require.NoError(t, err)

		require.NoError(t, migrateFrom(t.Context(), db, replacementFixture()))
		require.NoError(t, migrateFrom(t.Context(), db, replacementFixture())) // idempotent

		var value string
		require.NoError(t, db.QueryRowContext(t.Context(), "SELECT value FROM samples WHERE id = 2").Scan(&value))
		assert.Equal(t, "live data", value)

		var count int
		require.NoError(t, db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM schema_migrations").Scan(&count))
		assert.Equal(t, 4, count) // historical 1, 2, adopted 3, and newer 4
	})

	t.Run("incomplete historical database cannot silently adopt baseline", func(t *testing.T) {
		t.Parallel()

		db := baselineDatabase(t)
		old := baselineFixture()
		delete(old, "migrations/0002_index.sql")
		require.NoError(t, migrateFrom(t.Context(), db, old))

		err := migrateFrom(t.Context(), db, replacementFixture())

		require.ErrorContains(t, err, "must be upgraded to 2")

		var count int
		require.NoError(t, db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM schema_migrations").Scan(&count))
		assert.Equal(t, 1, count)
	})

	t.Run("invalid baseline marker fails before touching database", func(t *testing.T) {
		t.Parallel()

		db := baselineDatabase(t)
		bad := replacementFixture()
		bad["migrations/0003_baseline.sql"] = &fstest.MapFile{Data: []byte(baselineMarker + `1
CREATE TABLE samples (id INTEGER PRIMARY KEY);
`)}
		err := migrateFrom(t.Context(), db, bad)

		require.ErrorContains(t, err, "baseline must replace through version 2")

		var count int
		require.NoError(t, db.QueryRowContext(t.Context(), `
SELECT COUNT(*)
FROM sqlite_master
WHERE type = 'table'
`).Scan(&count))
		assert.Zero(t, count)
	})

	t.Run("rejects a baseline after an ordinary migration", func(t *testing.T) {
		t.Parallel()

		db := baselineDatabase(t)
		files := replacementFixture()
		files["migrations/0001_initial.sql"] = &fstest.MapFile{Data: []byte("SELECT 1;")}

		require.ErrorContains(t, migrateFrom(t.Context(), db, files), "baseline must be the earliest migration")
	})

	t.Run("rejects multiple baselines", func(t *testing.T) {
		t.Parallel()

		db := baselineDatabase(t)
		files := replacementFixture()
		files["migrations/0005_baseline.sql"] = &fstest.MapFile{Data: []byte(baselineMarker + "4\nSELECT 1;")}

		require.ErrorContains(t, migrateFrom(t.Context(), db, files), "baseline must be the earliest migration")
	})
}

// TestEmbeddedBaseline checks the current baseline without knowing its filename or schema.
func TestEmbeddedBaseline(t *testing.T) {
	t.Parallel()

	files, err := fs.Glob(migrationFiles, "migrations/*_baseline.sql")
	require.NoError(t, err)
	if len(files) == 0 {
		t.Skip("migrations have not been consolidated")
	}
	require.Len(t, files, 1, "expected exactly one embedded baseline")

	filename := files[0]
	baseline, err := parseMigration(migrationFiles, path.Base(filename))
	require.NoError(t, err)
	body, err := fs.ReadFile(migrationFiles, filename)
	require.NoError(t, err)

	db := baselineDatabase(t)
	require.NoError(t, migrateFrom(t.Context(), db, fstest.MapFS{
		filename: {Data: body},
	}))

	// A consolidated schema represents the historical version it replaces.
	_, err = db.ExecContext(t.Context(), `
UPDATE schema_migrations
SET version = ?,
    applied_at = 1
WHERE version = ?
`, baseline.replacesThrough, baseline.version)
	require.NoError(t, err)

	require.NoError(t, migrate(t.Context(), db))
	history := migrationHistory(t, db)
	assert.EqualValues(t, 1, history[baseline.replacesThrough])
	assert.Contains(t, history, baseline.version)

	require.NoError(t, migrate(t.Context(), db))
	assert.Equal(t, history, migrationHistory(t, db))

	// Compare the adopted schema to a fresh installation of the same release.
	fresh := baselineDatabase(t)
	require.NoError(t, migrate(t.Context(), fresh))
	assert.Equal(t, databaseSchema(t, fresh), databaseSchema(t, db))

	var count int
	require.NoError(t, db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM pragma_foreign_key_check").Scan(&count))
	assert.Zero(t, count)
}

// databaseSchema captures persistent schema objects for comparison after adoption.
func databaseSchema(t *testing.T, db *sql.DB) map[string]string {
	t.Helper()

	rows, err := db.QueryContext(t.Context(), `
SELECT
    type || ':' || name,
    sql
FROM sqlite_schema
WHERE sql IS NOT NULL
    AND name NOT LIKE 'sqlite_%'
`)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()

	schema := make(map[string]string)
	for rows.Next() {
		var name, definition string
		require.NoError(t, rows.Scan(&name, &definition))
		schema[name] = definition
	}
	require.NoError(t, rows.Err())

	return schema
}

// TestInitialUUIDSchema verifies the fresh schema and refuses a reset-version collision.
func TestInitialUUIDSchema(t *testing.T) {
	t.Parallel()
	t.Run("rejects incompatible schema with same migration version", func(t *testing.T) {
		t.Parallel()
		db := baselineDatabase(t)
		_, err := db.ExecContext(t.Context(), `
CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);

INSERT INTO schema_migrations
VALUES (1, 1);

CREATE TABLE notification_deliveries (id INTEGER PRIMARY KEY)
`)
		require.NoError(t, err)
		require.ErrorContains(t, migrate(t.Context(), db), "incompatible Warden database schema")
	})
	t.Run("fresh schema has UUID identifiers and valid foreign keys", func(t *testing.T) {
		t.Parallel()
		db := baselineDatabase(t)
		require.NoError(t, migrate(t.Context(), db))
		var kind string
		require.NoError(t, db.QueryRowContext(t.Context(), `
SELECT type
FROM pragma_table_info('incidents')
WHERE name = 'id'
`).Scan(&kind))
		assert.Equal(t, "TEXT", kind)
		require.NoError(t, db.QueryRowContext(t.Context(), `
SELECT type
FROM pragma_table_info('notification_deliveries')
WHERE name = 'id'
`).Scan(&kind))
		assert.Equal(t, "TEXT", kind)
		var count int
		require.NoError(t, db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM pragma_foreign_key_check`).Scan(&count))
		assert.Zero(t, count)
	})
}

// TestExpiryNotificationMigration preserves the version-one occurrence queue and audit trail.
func TestExpiryNotificationMigration(t *testing.T) {
	t.Parallel()

	initial, err := fs.ReadFile(migrationFiles, "migrations/0001_initial.sql")
	if err != nil {
		t.Skip("initial migration has been consolidated")
	}

	db := baselineDatabase(t)
	ctx := t.Context()
	require.NoError(t, migrateFrom(ctx, db, fstest.MapFS{
		"migrations/0001_initial.sql": {Data: initial},
	}))
	_, err = db.ExecContext(ctx, `
INSERT INTO notification_identities (name, identity)
VALUES ('ops', 'one');

INSERT INTO notification_deliveries (
        id,
        occurrence_id,
        kind,
        destination,
        payload,
        attempts,
        next_at,
        completed_at,
        state,
        identity
    )
VALUES (
        'delivery',
        'occurrence',
        'incident',
        'ops',
        '{}',
        1,
        0,
        1,
        'delivered',
        'one'
    );

INSERT INTO notification_attempts (delivery_id, number, completed_at)
VALUES ('delivery', 1, 1);

INSERT INTO notification_retries (delivery_id, previous_attempts, requested_at, actor)
VALUES ('delivery', 1, 1, 'operator');
`)
	require.NoError(t, err)
	require.NoError(t, migrate(ctx, db))

	var kind, identity string
	require.NoError(t, db.QueryRowContext(ctx, `
SELECT
    kind,
    identity
FROM notification_deliveries
WHERE id = 'delivery'
`).Scan(&kind, &identity))
	assert.Equal(t, "incident", kind)
	assert.Equal(t, "one", identity)
	var count int
	require.NoError(t, db.QueryRowContext(ctx, `
SELECT COUNT(*)
FROM notification_attempts
WHERE delivery_id = 'delivery'
`).Scan(&count))
	assert.Equal(t, 1, count)
	require.NoError(t, db.QueryRowContext(ctx, `
SELECT COUNT(*)
FROM notification_retries
WHERE delivery_id = 'delivery'
    AND actor = 'operator'
`).Scan(&count))
	assert.Equal(t, 1, count)
	require.NoError(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_foreign_key_check`).Scan(&count))
	assert.Zero(t, count)
	_, err = db.ExecContext(ctx, `
INSERT INTO notification_deliveries (id, occurrence_id, kind, destination, payload, next_at)
VALUES ('expiry', 'next', 'ban-expired', 'ops', '{}', 2)
`)
	require.NoError(t, err)
}
