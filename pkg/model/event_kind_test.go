package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestEventKindValid(t *testing.T) {
	t.Parallel()

	t.Run("user is valid", func(t *testing.T) {
		t.Parallel()

		assert.True(t, EventUser.Valid())
	})

	t.Run("admin is valid", func(t *testing.T) {
		t.Parallel()

		assert.True(t, EventAdmin.Valid())
	})

	t.Run("empty is invalid", func(t *testing.T) {
		t.Parallel()

		assert.False(t, EventKind("").Valid())
	})

	t.Run("unsupported value is invalid", func(t *testing.T) {
		t.Parallel()

		assert.False(t, EventKind("unknown").Valid())
	})
}
