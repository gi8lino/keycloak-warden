package overview

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOperationalQueryValidation(t *testing.T) {
	t.Parallel()

	t.Run("rejects invalid timeline pages without persistence", func(t *testing.T) {
		t.Parallel()
		service := &Service{}
		_, err := service.Timeline(t.Context(), "decision", 0)
		require.ErrorIs(t, err, ErrInvalid)
	})

	t.Run("rejects unsupported incident kinds without persistence", func(t *testing.T) {
		t.Parallel()
		service := &Service{}
		_, err := service.Incidents(t.Context(), IncidentQuery{Kind: "unknown"})
		require.ErrorIs(t, err, ErrInvalid)
	})
}
