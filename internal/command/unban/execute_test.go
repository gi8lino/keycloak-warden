package unban

import (
	"context"
	"errors"
	"testing"

	"github.com/gi8lino/keycloak-warden/internal/command/output"
	"github.com/gi8lino/keycloak-warden/pkg/client"
	"github.com/gi8lino/keycloak-warden/pkg/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExecute(t *testing.T) {
	t.Parallel()

	t.Run("stops before the first operation when context is canceled", func(t *testing.T) {
		t.Parallel()

		client, err := client.New("http://127.0.0.1:8080", "admin-secret")
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		batch, failures := execute(ctx, client, []string{"203.0.113.10"}, map[string]string{"203.0.113.10": "018f1234-5678-7000-8000-000000000001"}, model.ManualRouting{})

		assert.Equal(t, output.OperationUnban, batch.Operation)
		assert.Empty(t, batch.Results)
		assert.Zero(t, batch.Succeeded)
		assert.Zero(t, batch.Failed)
		require.Len(t, failures, 1)
		require.True(t, errors.Is(failures[0], context.Canceled))
	})
}

func TestDecisionIDsByIP(t *testing.T) {
	t.Parallel()

	t.Run("indexes active decision IDs by IP address", func(t *testing.T) {
		t.Parallel()

		ids := decisionIDsByIP([]model.BanSummary{
			{Decision: model.Decision{
				ID: "018f1234-5678-7000-8000-000000000001",
				IP: "203.0.113.10",
			}},
			{Decision: model.Decision{
				ID: "018f1234-5678-7000-8000-000000000002",
				IP: "203.0.113.20",
			}},
		})

		assert.Equal(t, map[string]string{"203.0.113.10": "018f1234-5678-7000-8000-000000000001", "203.0.113.20": "018f1234-5678-7000-8000-000000000002"}, ids)
	})
}
