package client

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gi8lino/keycloak-warden/pkg/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetPage(t *testing.T) {
	t.Parallel()

	t.Run("requests page 100 directly", func(t *testing.T) {
		t.Parallel()

		received := make(chan string, 1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			received <- r.URL.Query().Get("history-page")

			assert.Equal(t, "/warden/bans/018f1234-5678-7000-8000-000000000001", r.URL.Path)

			w.Header().Set("Content-Type", "application/json")

			assert.NoError(t, json.NewEncoder(w).Encode(model.Record{HistoryPage: 100}))
		}))
		defer server.Close()

		api, err := New(server.URL+"/warden", "secret")
		require.NoError(t, err)

		record, err := api.GetPage(t.Context(), "018f1234-5678-7000-8000-000000000001", 100)
		require.NoError(t, err)
		assert.Equal(t, "100", <-received)
		assert.Equal(t, 100, record.HistoryPage)
	})

	t.Run("rejects a nonpositive page without an API call", func(t *testing.T) {
		t.Parallel()

		api, err := New("http://127.0.0.1:8080", "secret")
		require.NoError(t, err)

		_, err = api.GetPage(t.Context(), "018f1234-5678-7000-8000-000000000001", 0)

		require.ErrorContains(t, err, "history-page")
	})
}

func TestBan(t *testing.T) {
	t.Parallel()

	t.Run("encodes the shared manual ban payload", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodPost, r.Method)
			assert.Equal(t, "/bans", r.URL.Path)
			assert.Equal(t, "Bearer secret", r.Header.Get("Authorization"))
			assert.Equal(t, "application/json", r.Header.Get("Content-Type"))

			body, err := io.ReadAll(r.Body)
			if !assert.NoError(t, err) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			assert.JSONEq(t, `{"ipAddress":"203.0.113.42","duration":"15m0s","reason":"Investigation","destinations":null,"notify":null}`, string(body))
			assert.NoError(t, json.NewEncoder(w).Encode(model.Record{Decision: model.Decision{
				ID:    "018f1234-5678-7000-8000-000000000001",
				State: model.DecisionBanned,
			}}))
		}))
		t.Cleanup(server.Close)

		api, err := New(server.URL, "secret")
		require.NoError(t, err)

		result, err := api.Ban(t.Context(), ManualBanRequest{
			IP:       "203.0.113.42",
			Duration: 15 * time.Minute,
			Reason:   "Investigation",
		})

		require.NoError(t, err)
		assert.Equal(t, "018f1234-5678-7000-8000-000000000001", result.Decision.ID)
		assert.Equal(t, model.DecisionBanned, result.Decision.State)
	})
}

func TestPublicResponseTypes(t *testing.T) {
	t.Parallel()

	t.Run("decisions and acknowledgements retain the wire fields", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "Bearer secret", r.Header.Get("Authorization"))

			_, _ = w.Write([]byte(`{"items":[{"decision":{"id":"018f1234-5678-7000-8000-000000000001","revision":4,"ipAddress":"203.0.113.1","state":"banned"},"sources":[{"kind":"manual","reason":"test"}],"deliveries":[{"destination":"webhook.edge","acknowledgedRevision":3}]}]}`))
		}))
		defer server.Close()

		api, err := New(server.URL, "secret")
		require.NoError(t, err)

		records, err := api.List(t.Context())
		require.NoError(t, err)
		require.Len(t, records, 1)
		assert.Equal(t, "203.0.113.1", records[0].Decision.IP)
		assert.Equal(t, model.DecisionBanned, records[0].Decision.State)
		assert.Equal(t, model.SourceManual, records[0].Sources[0].Kind)
		assert.Equal(t, int64(3), records[0].Deliveries[0].Revision)
	})
}

func TestDecisionIDValidation(t *testing.T) {
	t.Parallel()
	t.Run("rejects non UUID before sending a request", func(t *testing.T) {
		t.Parallel()
		api, err := New("http://127.0.0.1:8080", "secret")
		require.NoError(t, err)
		_, err = api.Get(t.Context(), "decision-one")
		require.ErrorContains(t, err, "invalid decision ID")
	})
}
