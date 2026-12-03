package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSourceKindValid(t *testing.T) {
	t.Parallel()

	t.Run("automatic is valid", func(t *testing.T) {
		t.Parallel()

		assert.True(t, SourceAutomatic.Valid())
	})

	t.Run("manual is valid", func(t *testing.T) {
		t.Parallel()

		assert.True(t, SourceManual.Valid())
	})

	t.Run("empty is invalid", func(t *testing.T) {
		t.Parallel()

		assert.False(t, SourceKind("").Valid())
	})

	t.Run("unsupported value is invalid", func(t *testing.T) {
		t.Parallel()

		assert.False(t, SourceKind("unknown").Valid())
	})
}
