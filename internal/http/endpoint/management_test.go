package endpoint

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gi8lino/keycloak-warden/pkg/model"
	"github.com/stretchr/testify/assert"
)

// managementQueries captures directory selectors without a network listener.
type managementQueries struct {
	OperationalQueries
	// filter contains the last forwarded query.
	filter model.BanFilter
}

// ManagedBans returns an empty directory.
func (q *managementQueries) ManagedBans(_ context.Context, f model.BanFilter, _ string) (model.BanPage, error) {
	q.filter = f
	return model.BanPage{Items: []model.BanSummary{}, Page: f.Page}, nil
}

func TestManagementRequests(t *testing.T) {
	t.Parallel()
	q := &managementQueries{}
	mux := http.NewServeMux()
	h := ManagedBans(q, slog.Default())
	mux.Handle("GET /management/bans", h)
	mux.Handle("GET /management/bans/{id}", h)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/management/bans?page=2&state=all&q=portal&source=automatic&destination=edge&enforcement=exhausted", nil))
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, model.BanFilter{Page: 2, State: "all", Search: "portal", Source: "automatic", Destination: "edge", Enforcement: "exhausted"}, q.filter)
	for _, suffix := range []string{"?page=0", "?q=a&q=b", "?unexpected=x"} {
		w = httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/management/bans"+suffix, nil))
		assert.Equal(t, http.StatusBadRequest, w.Code)
	}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/management/bans/018f1234-5678-7000-8000-000000000001", nil))
	assert.Equal(t, http.StatusNotFound, w.Code)
}
