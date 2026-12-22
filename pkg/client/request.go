package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	httpkitresponse "github.com/containeroo/httpkit/response"
)

const (
	// maxErrorBodyBytes limits reads from unsuccessful responses.
	maxErrorBodyBytes = 4096
	// maxErrorTextBytes limits the message returned to callers.
	maxErrorTextBytes = 256
)

// do performs an authenticated administrative request with bounded JSON response decoding.
func (c *Client) do(
	ctx context.Context,
	method, path string,
	payload any,
	target any,
) error {
	return c.doWithTimeout(ctx, method, path, payload, target, c.options.clientTimeout)
}

// doWithTimeout bounds each administrative request independently of the shared HTTP client.
func (c *Client) doWithTimeout(
	ctx context.Context,
	method, path string,
	payload any,
	target any,
	timeout time.Duration,
) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	body, err := encodeRequestBody(payload)
	if err != nil {
		return err
	}

	destination, err := c.requestURL(path)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, method, destination.String(), body)
	if err != nil {
		return fmt.Errorf("construct administrative request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+c.token.Reveal())

	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("administrative request failed: %w", err)
	}

	defer res.Body.Close() // nolint:errcheck

	if !httpkitresponse.IsSuccessfulStatus(res.StatusCode) {
		return responseError(res)
	}

	return c.decodeResponse(res.Body, target)
}

// encodeRequestBody marshals an optional JSON request body.
func encodeRequestBody(payload any) (io.Reader, error) {
	if payload == nil {
		return nil, nil
	}

	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	return bytes.NewReader(encoded), nil
}

// requestURL joins an escaped API path and its query to the configured base URL.
func (c *Client) requestURL(path string) (url.URL, error) {
	destination := *c.url
	pathPart, query, hasQuery := strings.Cut(path, "?")

	decodedPath, err := url.PathUnescape(pathPart)
	if err != nil {
		return url.URL{}, fmt.Errorf("invalid administrative request path: %w", err)
	}

	destination.Path = c.url.Path + decodedPath
	destination.RawPath = c.url.EscapedPath() + pathPart
	if hasQuery {
		destination.RawQuery = query
	}

	return destination, nil
}

// responseError extracts a bounded diagnostic while preserving the HTTP status.
func responseError(res *http.Response) error {
	message, _ := io.ReadAll(io.LimitReader(res.Body, maxErrorBodyBytes))
	var problem struct {
		// Error contains the safe error message returned by the API.
		Error string `json:"error"`
	}

	text := strings.TrimSpace(string(message))
	if json.Unmarshal(message, &problem) == nil && problem.Error != "" {
		text = problem.Error
	}
	if len(text) > maxErrorTextBytes {
		text = text[:maxErrorTextBytes]
	}

	return &Error{
		Code:    res.StatusCode,
		Message: text,
	}
}

// decodeResponse reads and validates the bounded administrative JSON response.
func (c *Client) decodeResponse(body io.Reader, target any) error {
	// Read one byte beyond the limit so an oversized response is never accepted.
	data, err := io.ReadAll(io.LimitReader(body, int64(c.options.maxAdminResponseBytes)+1))
	if err != nil {
		return fmt.Errorf("read application response: %w", err)
	}

	if len(data) > c.options.maxAdminResponseBytes {
		return fmt.Errorf("application response exceeds %d bytes", c.options.maxAdminResponseBytes)
	}

	// A null response silently leaves a struct at its zero value.
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return errors.New("decode application response: expected a JSON value, got null")
	}

	// Unmarshal rejects trailing JSON documents and any non-whitespace suffix.
	if err := json.Unmarshal(data, target); err != nil {
		return fmt.Errorf("decode application response: %w", err)
	}

	return nil
}
