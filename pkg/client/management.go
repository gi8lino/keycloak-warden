package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// ListBans searches all matching decisions before selecting a page.
func (c *Client) ListBans(ctx context.Context, f model.BanFilter) (model.BanPage, error) {
	var out model.BanPage
	if f.Page < 0 {
		return out, errors.New("invalid ban page")
	}

	q := url.Values{"page": {strconv.Itoa(max(1, f.Page))}}
	setIfNotEmpty(q, "state", f.State)
	setIfNotEmpty(q, "source", f.Source)
	setIfNotEmpty(q, "destination", f.Destination)
	setIfNotEmpty(q, "enforcement", f.Enforcement)
	setIfNotEmpty(q, "q", f.Search)

	err := c.do(ctx, http.MethodGet, "/bans?"+q.Encode(), nil, &out)
	return out, err
}

// setIfNotEmpty leaves unspecified filters out of the request.
func setIfNotEmpty(query url.Values, name, value string) {
	if value != "" {
		query.Set(name, value)
	}
}

// GetBan returns the decision summary with its current sources, deliveries and latest linked Keycloak incident.
func (c *Client) GetBan(ctx context.Context, id string) (model.BanDetails, error) {
	var out model.BanDetails
	if !model.ValidID(id) {
		return out, errors.New("invalid decision ID")
	}

	err := c.do(ctx, http.MethodGet, "/bans/"+id, nil, &out)
	return out, err
}

// Activity returns one page of events. An empty ID selects global activity.
func (c *Client) Activity(ctx context.Context, id string, page int) (model.ActivityPage, error) {
	var out model.ActivityPage
	if page < 1 {
		return out, errors.New("invalid activity page")
	}

	path := "/activity"
	if id != "" {
		if !model.ValidID(id) {
			return out, errors.New("invalid decision ID")
		}

		path = "/bans/" + id + path
	}

	err := c.do(ctx, http.MethodGet, path+"?page="+strconv.Itoa(page), nil, &out)
	return out, err
}

// SystemStatus returns maintenance, worker state and destination health.
func (c *Client) SystemStatus(ctx context.Context) (model.SystemStatus, error) {
	var out model.SystemStatus

	err := c.doWithTimeout(ctx, http.MethodGet, "/system", nil, &out, c.options.maintenanceClientTimeout)
	return out, err
}

// Configuration reads enabled rules and public destination settings.
func (c *Client) Configuration(ctx context.Context) (model.Configuration, error) {
	var out model.Configuration

	err := c.do(ctx, http.MethodGet, "/configuration", nil, &out)
	return out, err
}

// Review retrieves a ban or recorded incident and its timeline.
func (c *Client) Review(ctx context.Context, id string, page int) (model.Review, error) {
	var out model.Review
	if !model.ValidID(id) || page < 1 {
		return out, errors.New("invalid review ID or page")
	}
	err := c.do(ctx, http.MethodGet, "/reviews/"+id+"?page="+strconv.Itoa(page), nil, &out)
	return out, err
}
