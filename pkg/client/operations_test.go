package client_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gi8lino/keycloak-warden/pkg/client"
	"github.com/gi8lino/keycloak-warden/pkg/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOperationalClient(t *testing.T) {
	t.Parallel()

	const id = "018f1234-5678-7000-8000-000000000001"

	t.Run("decodes destination health including exhausted releases", func(t *testing.T) {
		t.Parallel()

		expected := []model.DestinationHealth{{
			Destination:     "edge",
			Pending:         2,
			Retrying:        3,
			Exhausted:       4,
			FailedUnbans:    2,
			ExhaustedUnbans: 1,
			Delivered:       5,
		}}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodGet, r.Method)
			assert.Equal(t, "/deliveries/health", r.URL.Path)
			assert.NoError(t, json.NewEncoder(w).Encode(expected))
		}))
		t.Cleanup(server.Close)
		api, err := client.New(server.URL, "secret")
		require.NoError(t, err)

		health, err := api.DeliveryHealth(t.Context())
		require.NoError(t, err)
		assert.Equal(t, expected, health)
	})

	t.Run("retrieves a specific decision timeline page", func(t *testing.T) {
		t.Parallel()

		expected := model.TimelinePage{
			DecisionID: id,
			Page:       2,
			NextPage:   3,
			Items: []model.TimelineEvent{{
				Revision:    4,
				Destination: "edge",
				Detail:      "retry requested",
				Actor:       "operator",
			}},
		}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodGet, r.Method)
			assert.Equal(t, "/bans/"+id+"/timeline", r.URL.Path)
			assert.Equal(t, "2", r.URL.Query().Get("page"))
			assert.NoError(t, json.NewEncoder(w).Encode(expected))
		}))
		t.Cleanup(server.Close)
		api, err := client.New(server.URL, "secret")
		require.NoError(t, err)

		page, err := api.DecisionTimeline(t.Context(), id, 2)
		require.NoError(t, err)
		assert.Equal(t, expected, page)
	})

	t.Run("encodes incident filters without losing special characters", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodGet, r.Method)
			assert.Equal(t, "/incidents", r.URL.Path)
			assert.Equal(t, id, r.URL.Query().Get("before-id"))
			assert.Equal(t, "rule+name", r.URL.Query().Get("rule"))
			assert.Equal(t, "admin", r.URL.Query().Get("kind"))
			assert.NoError(t, json.NewEncoder(w).Encode(model.IncidentPage{
				Items: []model.Incident{{
					ID:        id,
					Rule:      "rule+name",
					EventKind: "admin",
				}},
				NextBeforeID: id,
			}))
		}))
		t.Cleanup(server.Close)
		api, err := client.New(server.URL, "secret")
		require.NoError(t, err)

		page, err := api.ListIncidents(t.Context(), client.IncidentFilter{
			BeforeID: id,
			Rule:     "rule+name",
			Kind:     "admin",
		})
		require.NoError(t, err)
		require.Len(t, page.Items, 1)
		assert.Equal(t, "rule+name", page.Items[0].Rule)
		assert.Equal(t, id, page.NextBeforeID)
	})

	t.Run("rejects invalid selectors without contacting the server", func(t *testing.T) {
		t.Parallel()

		api, err := client.New("http://127.0.0.1:1", "secret")
		require.NoError(t, err)

		_, err = api.DecisionTimeline(t.Context(), "invalid", 1)
		require.ErrorContains(t, err, "invalid timeline selector")
		_, err = api.DecisionTimeline(t.Context(), id, 0)
		require.ErrorContains(t, err, "invalid timeline selector")
		_, err = api.ListIncidents(t.Context(), client.IncidentFilter{BeforeID: "invalid"})
		require.ErrorContains(t, err, "invalid incident cursor")
		require.ErrorContains(t, api.RetryDelivery(t.Context(), model.RetryRequest{}), "invalid decision ID")
	})
}
