package bootstrap

import (
	"context"
	"errors"
	"testing"

	"github.com/gi8lino/keycloak-warden/internal/destinations"
	"github.com/gi8lino/keycloak-warden/internal/providers/webhook"
	"github.com/stretchr/testify/require"
)

// roleAdmissionState supplies existing obligations independently of runtime providers.
type roleAdmissionState struct {
	// enforcement identifies unfinished enforcement destinations.
	enforcement []string
	// notifications identifies unfinished notification destinations.
	notifications []string
	// notificationErr simulates failure to read notification obligations.
	notificationErr error
}

// ManagedTargets reports unfinished enforcement destinations.
func (s roleAdmissionState) ManagedTargets(context.Context) ([]string, error) {
	return s.enforcement, nil
}

// ManagedNotificationTargets reports unfinished notification destinations.
func (s roleAdmissionState) ManagedNotificationTargets(context.Context) ([]string, error) {
	return s.notifications, s.notificationErr
}

func TestDestinationRoleAdmission(t *testing.T) {
	t.Parallel()
	catalog := destinations.NewCatalog()
	require.NoError(t, catalog.Register("edge", webhook.Config{
		Role: destinations.Enforcement,
		URL:  "https://example.com/edge",
	}))
	require.NoError(t, catalog.Register("alerts", webhook.Config{URL: "https://example.com/alerts"}))

	t.Run("accepts existing obligations with unchanged roles", func(t *testing.T) {
		t.Parallel()
		state := roleAdmissionState{
			enforcement:   []string{"edge"},
			notifications: []string{"alerts"},
		}
		require.NoError(t, ValidateDestinationRoles(t.Context(), state, catalog))
	})
	t.Run("rejects changing enforcement into notification", func(t *testing.T) {
		t.Parallel()
		state := roleAdmissionState{enforcement: []string{"alerts"}}
		require.ErrorContains(t, ValidateDestinationRoles(t.Context(), state, catalog), `enforcement destination "alerts" has outstanding work`)
	})
	t.Run("rejects changing notification into enforcement", func(t *testing.T) {
		t.Parallel()
		state := roleAdmissionState{notifications: []string{"edge"}}
		require.ErrorContains(t, ValidateDestinationRoles(t.Context(), state, catalog), `notification destination "edge" has outstanding work`)
	})
	t.Run("rejects removal of subscribed notification destination", func(t *testing.T) {
		t.Parallel()
		state := roleAdmissionState{notifications: []string{"removed"}}
		require.ErrorContains(t, ValidateDestinationRoles(t.Context(), state, catalog), `notification destination "removed" has outstanding work`)
	})
	t.Run("fails closed when notification obligations cannot be read", func(t *testing.T) {
		t.Parallel()
		failure := errors.New("notification store unavailable")
		state := roleAdmissionState{notificationErr: failure}
		require.ErrorIs(t, ValidateDestinationRoles(t.Context(), state, catalog), failure)
	})
}
