package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// ManualBanRequest specifies a manual ban or extension.
type ManualBanRequest struct {
	// ManualRouting selects enforcement destinations and notification recipients.
	model.ManualRouting
	// IP identifies the address to ban.
	IP string
	// Duration is the requested ban duration.
	Duration time.Duration
	// Reason describes why the ban was requested.
	Reason string
}

// Ban creates or extends a manual ban.
func (c *Client) Ban(ctx context.Context, request ManualBanRequest) (model.Record, error) {
	return c.doBanRequest(ctx, http.MethodPost, "/bans", model.CreateBanRequest{
		ManualRouting: request.ManualRouting,
		IP:            request.IP,
		Duration:      request.Duration.String(),
		Reason:        request.Reason,
	})
}

// Unban releases all or explicitly selected destinations for the specified decision ID.
func (c *Client) Unban(ctx context.Context, decisionID string, routing model.ManualRouting) (model.Record, error) {
	if !model.ValidID(decisionID) {
		return model.Record{}, errors.New("invalid decision ID")
	}

	return c.doBanRequest(ctx, http.MethodPost, "/bans/"+url.PathEscape(decisionID)+"/release", routing)
}

// Get retrieves one persisted decision with its newest bounded history page.
func (c *Client) Get(ctx context.Context, decisionID string) (model.Record, error) {
	return c.GetPage(ctx, decisionID, 1)
}

// GetPage retrieves a one-based history page.
// The decision and acknowledgements always describe the latest persisted state.
func (c *Client) GetPage(ctx context.Context, decisionID string, page int) (model.Record, error) {
	return c.GetPageThroughRevision(ctx, decisionID, page, 0)
}

// GetPageThroughRevision excludes revisions newer than the first page of a traversal.
// A zero revision selects the latest history.
func (c *Client) GetPageThroughRevision(
	ctx context.Context,
	decisionID string,
	page int,
	throughRevision int64,
) (model.Record, error) {
	if !model.ValidID(decisionID) {
		return model.Record{}, errors.New("invalid decision ID")
	}

	if throughRevision < 0 {
		return model.Record{}, errors.New("history revision must be nonnegative")
	}

	if page < 1 {
		return model.Record{}, errors.New("history-page must be positive")
	}

	path := "/bans/" + url.PathEscape(decisionID)
	query := url.Values{}

	if page != 1 {
		query.Set("history-page", strconv.Itoa(page))
	}

	if throughRevision != 0 {
		query.Set("history-through-revision", strconv.FormatInt(throughRevision, 10))
	}

	if len(query) > 0 {
		path += "?" + query.Encode()
	}

	return c.doBanRequest(ctx, http.MethodGet, path, nil)
}

// List fetches all effective bans using bounded API pages for CLI consumers.
func (c *Client) List(ctx context.Context) ([]model.Record, error) {
	records := []model.Record{}
	after := ""
	for {
		page, err := c.ListActivePage(ctx, after)
		if err != nil {
			return nil, err
		}

		records = append(records, page.Items...)
		if page.NextAfterIP == "" {
			return records, nil
		}
		if page.NextAfterIP <= after {
			return nil, errors.New("non-advancing active-ban cursor")
		}
		after = page.NextAfterIP
	}
}

// ListActivePage retrieves one live page; concurrent changes appear when the listing is refreshed.
func (c *Client) ListActivePage(ctx context.Context, after string) (model.ActiveBanPage, error) {
	path := "/bans"
	if after != "" {
		path += "?" + url.Values{"after-ip": {after}}.Encode()
	}
	var page model.ActiveBanPage
	err := c.do(ctx, http.MethodGet, path, nil, &page)
	return page, err
}

// doBanRequest executes an administrative ban request and decodes its record.
func (c *Client) doBanRequest(ctx context.Context, method, path string, payload any) (model.Record, error) {
	var result model.Record

	if err := c.do(ctx, method, path, payload, &result); err != nil {
		return model.Record{}, err
	}

	return result, nil
}

// Destinations returns the safe manual-action catalog from the running server.
func (c *Client) Destinations(ctx context.Context) (model.DestinationCatalog, error) {
	var catalog model.DestinationCatalog
	err := c.do(ctx, http.MethodGet, "/destinations", nil, &catalog)
	return catalog, err
}
