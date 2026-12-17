package model

import (
	"testing"
	"uuid"

	"github.com/stretchr/testify/assert"
)

func TestValidID(t *testing.T) {
	t.Parallel()

	t.Run("accepts generated UUIDv7", func(t *testing.T) {
		t.Parallel()

		assert.True(t, ValidID(uuid.NewV7().String()))
	})

	t.Run("rejects UUIDv4", func(t *testing.T) {
		t.Parallel()

		assert.False(t, ValidID("018f1234-5678-4000-8000-000000000001"))
	})

	t.Run("rejects non RFC variant", func(t *testing.T) {
		t.Parallel()

		assert.False(t, ValidID("018f1234-5678-7000-0000-000000000001"))
	})

	t.Run("rejects uppercase", func(t *testing.T) {
		t.Parallel()

		assert.False(t, ValidID("018F1234-5678-7000-8000-000000000001"))
	})

	t.Run("rejects malformed IDs", func(t *testing.T) {
		t.Parallel()

		assert.False(t, ValidID("decision-1"))
	})

	t.Run("rejects empty IDs", func(t *testing.T) {
		t.Parallel()

		assert.False(t, ValidID(""))
	})
}
