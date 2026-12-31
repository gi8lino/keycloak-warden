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
			page := model.BanPage{
				Items:    []model.BanSummary{{Decision: model.Decision{IP: "203.0.113.1"}}},
				NextPage: 2,
			}
			if r.URL.Query().Get("page") != "1" {
				assert.Equal(t, "2", r.URL.Query().Get("page"))
				page.Items[0].Decision.IP = "203.0.113.2"
				page.NextPage = 0
			}
			assert.NoError(t, json.NewEncoder(w).Encode(page))
		}))
		defer server.Close()
		c, err := New(server.URL, "token", WithMaxResponseBytes(512))
		require.NoError(t, err)
		records, err := c.List(t.Context())
		require.NoError(t, err)
		require.Len(t, records, 2)
		assert.Equal(t, "203.0.113.2", records[1].Decision.IP)
	})
	t.Run("rejects a repeated page", func(t *testing.T) {
		t.Parallel()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"items":[],"nextPage":1}`))
		}))
		defer server.Close()
		c, err := New(server.URL, "token")
		require.NoError(t, err)
		_, err = c.List(t.Context())
		require.ErrorContains(t, err, "non-advancing")
	})
}
