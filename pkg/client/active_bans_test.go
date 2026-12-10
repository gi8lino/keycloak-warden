package client

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gi8lino/keycloak-warden/pkg/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListActivePages(t *testing.T) {
	t.Parallel()
	t.Run("traverses pages smaller than the response limit", func(t *testing.T) {
		t.Parallel()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			page := model.ActiveBanPage{
				Items:       []model.Record{{Decision: model.Decision{IP: "203.0.113.1"}}},
				NextAfterIP: "203.0.113.1",
			}
			if r.URL.Query().Get("after-ip") != "" {
				assert.Equal(t, "203.0.113.1", r.URL.Query().Get("after-ip"))
				page.Items[0].Decision.IP = "203.0.113.2"
				page.NextAfterIP = ""
			}
			assert.NoError(t, json.NewEncoder(w).Encode(page))
		}))
		defer server.Close()
		c, err := New(server.URL, "token", WithMaxResponseBytes(256))
		require.NoError(t, err)
		records, err := c.List(t.Context())
		require.NoError(t, err)
		require.Len(t, records, 2)
		assert.Equal(t, "203.0.113.2", records[1].Decision.IP)
	})
	t.Run("rejects a repeated cursor", func(t *testing.T) {
		t.Parallel()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"items":[],"nextAfterIp":"203.0.113.1"}`))
		}))
		defer server.Close()
		c, err := New(server.URL, "token")
		require.NoError(t, err)
		_, err = c.List(t.Context())
		require.ErrorContains(t, err, "non-advancing")
	})
}
