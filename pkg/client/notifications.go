package client

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// ListNotifications retrieves a page of retained notification deliveries.
func (c *Client) ListNotifications(ctx context.Context, beforeID string) (model.NotificationPage, error) {
	var result model.NotificationPage

	if beforeID != "" && !model.ValidID(beforeID) {
		return result, errors.New("invalid notification cursor")
	}

	path := "/notifications"

	if beforeID != "" {
		path += "?before-id=" + beforeID
	}

	err := c.do(ctx, http.MethodGet, path, nil, &result)

	return result, err
}

// NotificationAttempts retrieves a page of completed notification sends.
func (c *Client) NotificationAttempts(ctx context.Context, id string, beforeNumber int64) (model.NotificationAttemptPage, error) {
	var result model.NotificationAttemptPage

	if !model.ValidID(id) || beforeNumber < 0 {
		return result, errors.New("invalid notification attempt selector")
	}

	path := "/notifications/" + id + "/attempts"

	if beforeNumber > 0 {
		path += "?before-number=" + strconv.FormatInt(beforeNumber, 10)
	}

	err := c.do(ctx, http.MethodGet, path, nil, &result)

	return result, err
}

// RetryNotification requeues one eligible exhausted notification delivery.
func (c *Client) RetryNotification(ctx context.Context, id string, request model.NotificationRetryRequest) error {
	if !model.ValidID(id) {
		return errors.New("invalid notification delivery ID")
	}

	var result model.RetryResponse

	return c.do(ctx, http.MethodPost, "/notifications/"+id+"/retry", request, &result)
}
