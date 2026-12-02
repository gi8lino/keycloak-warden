package bans

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestActiveBanCursor(t *testing.T) {
	t.Parallel()
	service := &AdminService{}
	t.Run("rejects invalid addresses before storage", func(t *testing.T) {
		t.Parallel()
		_, err := service.ListActivePage(t.Context(), time.Now(), "not-an-ip")
		require.ErrorIs(t, err, ErrInvalid)
	})
	t.Run("rejects noncanonical mapped addresses", func(t *testing.T) {
		t.Parallel()
		_, err := service.ListActivePage(t.Context(), time.Now(), "::ffff:203.0.113.1")
		require.ErrorIs(t, err, ErrInvalid)
	})
}
