package sqlite

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
