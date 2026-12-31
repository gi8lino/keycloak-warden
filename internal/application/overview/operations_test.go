package overview

import (
	"testing"

	"github.com/gi8lino/keycloak-warden/internal/application/detection"
	"github.com/gi8lino/keycloak-warden/internal/application/query"
	"github.com/stretchr/testify/require"
)

func TestOperationalQueryValidation(t *testing.T) {
	t.Parallel()

	t.Run("rejects invalid activity pages without persistence", func(t *testing.T) {
		t.Parallel()
		service := &Service{}
		_, err := service.Activity(t.Context(), "decision", 0)
		require.ErrorIs(t, err, query.ErrInvalid)
	})

	t.Run("rejects unsupported incident kinds without persistence", func(t *testing.T) {
		t.Parallel()
		service := &Service{}
		_, err := service.Incidents(t.Context(), detection.IncidentQuery{Kind: "unknown"})
		require.ErrorIs(t, err, query.ErrInvalid)
	})
}
