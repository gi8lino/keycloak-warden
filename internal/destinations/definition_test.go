package destinations

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRoleValid(t *testing.T) {
	t.Parallel()

	t.Run("enforcement is valid", func(t *testing.T) {
		t.Parallel()

		assert.True(t, Enforcement.Valid())
	})

	t.Run("notification is valid", func(t *testing.T) {
		t.Parallel()

		assert.True(t, Notification.Valid())
	})

	t.Run("empty is invalid", func(t *testing.T) {
		t.Parallel()

		assert.False(t, Role("").Valid())
	})

	t.Run("unsupported value is invalid", func(t *testing.T) {
		t.Parallel()

		assert.False(t, Role("unknown").Valid())
	})
}
