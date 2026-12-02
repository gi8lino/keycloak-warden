package sqlite

import (
	"fmt"
	"testing"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestActiveBanPagination(t *testing.T) {
	t.Parallel()
	store := testStore(t)
	now := time.Now().UTC()
	for i := 0; i < 25; i++ {
		until := now.Add(time.Hour)
		if i == 0 {
			until = now.Add(time.Second)
		}
		_, err := bans.ApplyManualBan(t.Context(), store, fmt.Sprintf("203.0.113.%d", i), until, "test", now, []string{"edge"}, nil)
		require.NoError(t, err)
	}
	first, err := store.ListActivePage(t.Context(), now, "")
	require.NoError(t, err)
	require.Len(t, first.Items, bans.ActivePageSize)
	require.NotEmpty(t, first.NextAfterIP)
	assert.Len(t, first.Items[0].Sources, 1)
	assert.Len(t, first.Items[0].Deliveries, 1)

	// Expiry of an earlier record must not shift the cursor past an unseen record.
	second, err := store.ListActivePage(t.Context(), now.Add(2*time.Second), first.NextAfterIP)
	require.NoError(t, err)
	require.Len(t, second.Items, bans.ActivePageSize)
	assert.Greater(t, second.Items[0].Decision.IP, first.NextAfterIP)
	third, err := store.ListActivePage(t.Context(), now.Add(2*time.Second), second.NextAfterIP)
	require.NoError(t, err)
	assert.Len(t, third.Items, 5)
	assert.Empty(t, third.NextAfterIP)
}
