package appflags

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNormalizeSelection(t *testing.T) {
	t.Parallel()

	t.Run("omitted flag uses defaults", func(t *testing.T) {
		t.Parallel()

		assert.Nil(t, normalizeSelection([]string{}))
	})

	t.Run("explicit empty flag suppresses defaults", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{}, normalizeSelection([]string{""}))
	})

	t.Run("explicit destinations are preserved", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"edge", "firewall"}, normalizeSelection([]string{"edge", "firewall"}))
	})
}
