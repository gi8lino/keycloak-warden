package client

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gi8lino/keycloak-warden/pkg/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestManagementClient(t *testing.T) {
	t.Parallel()

	c, err := New("http://127.0.0.1:8080/admin", "secret")
	require.NoError(t, err)

	const id = "018f1234-5678-7000-8000-000000000001"
	var paths []string
	c.http.Transport = maintenanceTransport(func(r *http.Request) (*http.Response, error) {
		assert.Equal(t, "Bearer secret", r.Header.Get("Authorization"))
		paths = append(paths, r.URL.RequestURI())

		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader("{}")),
		}, nil
	})

	ctx := t.Context()

	_, err = c.ListBans(ctx, model.BanFilter{Search: "a & b", State: "all"})
	require.NoError(t, err)

	_, err = c.ListBans(ctx, model.BanFilter{
		Page:        2,
		Source:      "manual",
		Destination: "edge",
		Enforcement: "pending",
	})
	require.NoError(t, err)

	_, err = c.GetBan(ctx, id)
	require.NoError(t, err)

	_, err = c.GetPageThroughRevision(ctx, id, 2, 4)
	require.NoError(t, err)

	_, err = c.Activity(ctx, id, 2)
	require.NoError(t, err)

	_, err = c.Activity(ctx, "", 1)
	require.NoError(t, err)

	_, err = c.SystemStatus(ctx)
	require.NoError(t, err)

	_, err = c.Configuration(ctx)
	require.NoError(t, err)

	_, err = c.Activity(ctx, "bad", 1)
	require.Error(t, err)

	assert.Equal(t, []string{
		"/admin/bans?page=1&q=a+%26+b&state=all",
		"/admin/bans?destination=edge&enforcement=pending&page=2&source=manual",
		"/admin/bans/" + id,
		"/admin/bans/" + id + "/deliveries?history-page=2&history-through-revision=4",
		"/admin/bans/" + id + "/activity?page=2",
		"/admin/activity?page=1",
		"/admin/system",
		"/admin/configuration",
	}, paths)
}
