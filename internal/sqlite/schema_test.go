package sqlite

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
		defer rows.Close() //nolint:errcheck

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
