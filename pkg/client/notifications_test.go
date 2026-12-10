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

func TestNotificationClient(t *testing.T) {
	t.Parallel()

	const id = "018f1234-5678-7000-8000-000000000001"

	t.Run("lists notifications with a cursor and preserves the route prefix", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodGet, r.Method)
			assert.Equal(t, "/warden/notifications", r.URL.Path)
			assert.Equal(t, id, r.URL.Query().Get("before-id"))
			assert.Equal(t, "Bearer secret", r.Header.Get("Authorization"))
			assert.NoError(t, json.NewEncoder(w).Encode(model.NotificationPage{
				Items: []model.NotificationDelivery{{
					ID:          id,
					Destination: "slack",
					Status:      model.DeliveryExhausted,
				}},
				NextBeforeID: id,
			}))
		}))
		t.Cleanup(server.Close)
		api, err := client.New(server.URL+"/warden", "secret")
		require.NoError(t, err)

		page, err := api.ListNotifications(t.Context(), id)
		require.NoError(t, err)
		require.Len(t, page.Items, 1)
		assert.Equal(t, model.DeliveryExhausted, page.Items[0].Status)
		assert.Equal(t, id, page.NextBeforeID)
	})

	t.Run("retrieves older attempts with an exclusive numeric cursor", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodGet, r.Method)
			assert.Equal(t, "/notifications/"+id+"/attempts", r.URL.Path)
			assert.Equal(t, "8", r.URL.Query().Get("before-number"))
			assert.NoError(t, json.NewEncoder(w).Encode(model.NotificationAttemptPage{
				Items: []model.NotificationAttempt{{
					Number: 7,
					Error:  "receiver unavailable",
				}},
				NextBeforeNumber: 7,
			}))
		}))
		t.Cleanup(server.Close)
		api, err := client.New(server.URL, "secret")
		require.NoError(t, err)

		page, err := api.NotificationAttempts(t.Context(), id, 8)
		require.NoError(t, err)
		require.Len(t, page.Items, 1)
		assert.Equal(t, "receiver unavailable", page.Items[0].Error)
		assert.EqualValues(t, 7, page.NextBeforeNumber)
	})

	t.Run("retries a notification using the authenticated operator", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodPost, r.Method)
			assert.Equal(t, "/notifications/"+id+"/retry", r.URL.Path)
			assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
			var request model.NotificationRetryRequest
			if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&request)) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			assert.Equal(t, "operator", request.Actor)
			assert.NoError(t, json.NewEncoder(w).Encode(model.RetryResponse{Queued: true}))
		}))
		t.Cleanup(server.Close)
		api, err := client.New(server.URL, "secret")
		require.NoError(t, err)

		require.NoError(t, api.RetryNotification(t.Context(), id, model.NotificationRetryRequest{Actor: "operator"}))
	})

	t.Run("rejects invalid notification selectors before transport", func(t *testing.T) {
		t.Parallel()

		api, err := client.New("http://127.0.0.1:1", "secret")
		require.NoError(t, err)

		_, err = api.ListNotifications(t.Context(), "invalid")
		require.ErrorContains(t, err, "invalid notification cursor")
		_, err = api.NotificationAttempts(t.Context(), id, -1)
		require.ErrorContains(t, err, "invalid notification attempt selector")
		_, err = api.NotificationAttempts(t.Context(), "invalid", 0)
		require.ErrorContains(t, err, "invalid notification attempt selector")
		require.ErrorContains(t, api.RetryNotification(t.Context(), "invalid", model.NotificationRetryRequest{}), "invalid notification delivery ID")
	})
}
