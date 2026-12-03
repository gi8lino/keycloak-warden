package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNotificationKindValid(t *testing.T) {
	t.Parallel()

	t.Run("incident is valid", func(t *testing.T) {
		t.Parallel()

		assert.True(t, NotificationIncident.Valid())
	})

	t.Run("manual ban is valid", func(t *testing.T) {
		t.Parallel()

		assert.True(t, NotificationManualBan.Valid())
	})

	t.Run("manual release is valid", func(t *testing.T) {
		t.Parallel()

		assert.True(t, NotificationManualRelease.Valid())
	})

	t.Run("ban expired is valid", func(t *testing.T) {
		t.Parallel()

		assert.True(t, NotificationBanExpired.Valid())
	})

	t.Run("empty is invalid", func(t *testing.T) {
		t.Parallel()

		assert.False(t, NotificationKind("").Valid())
	})

	t.Run("unsupported value is invalid", func(t *testing.T) {
		t.Parallel()

		assert.False(t, NotificationKind("unknown").Valid())
	})
}
