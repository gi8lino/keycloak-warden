package notifications

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCanRetry(t *testing.T) {
	t.Parallel()
	t.Run("accepts exhausted delivery to its original destination", func(t *testing.T) {
		t.Parallel()
		assert.True(t, CanRetry(Exhausted, "original", "original"))
	})
	t.Run("rejects reassigned destinations", func(t *testing.T) {
		t.Parallel()
		assert.False(t, CanRetry(Exhausted, "original", "replacement"))
	})
	t.Run("rejects removed destinations", func(t *testing.T) {
		t.Parallel()
		assert.False(t, CanRetry(Exhausted, "original", ""))
	})
	t.Run("rejects unknown identities", func(t *testing.T) {
		t.Parallel()
		assert.False(t, CanRetry(Exhausted, "", ""))
	})
	t.Run("rejects pending and delivered notifications", func(t *testing.T) {
		t.Parallel()
		assert.False(t, CanRetry(Pending, "original", "original"))
		assert.False(t, CanRetry(Delivered, "original", "original"))
	})
}
