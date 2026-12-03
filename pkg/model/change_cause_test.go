package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestChangeCauseValid(t *testing.T) {
	t.Parallel()

	t.Run("automatic is valid", func(t *testing.T) {
		t.Parallel()

		assert.True(t, ChangeAutomatic.Valid())
	})

	t.Run("manual is valid", func(t *testing.T) {
		t.Parallel()

		assert.True(t, ChangeManual.Valid())
	})

	t.Run("release is valid", func(t *testing.T) {
		t.Parallel()

		assert.True(t, ChangeRelease.Valid())
	})

	t.Run("expiry is valid", func(t *testing.T) {
		t.Parallel()

		assert.True(t, ChangeExpiry.Valid())
	})

	t.Run("reconciled is valid", func(t *testing.T) {
		t.Parallel()

		assert.True(t, ChangeReconciled.Valid())
	})

	t.Run("empty is invalid", func(t *testing.T) {
		t.Parallel()

		assert.False(t, ChangeCause("").Valid())
	})

	t.Run("unsupported value is invalid", func(t *testing.T) {
		t.Parallel()

		assert.False(t, ChangeCause("unknown").Valid())
	})
}
