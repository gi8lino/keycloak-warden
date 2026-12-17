// Package cloudflare reconciles Warden-owned zone IP Access rules.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	httpkitresponse "github.com/containeroo/httpkit/response"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

const (
	// ruleModeBlock instructs Cloudflare to deny traffic from a matching address.
	ruleModeBlock = "block"
	// ruleOwnerPrefix marks access rules created from Warden decisions.
	ruleOwnerPrefix = "warden:"
	// defaultDeliveryTimeout bounds a complete reconciliation when the client has no deadline.
	defaultDeliveryTimeout = 5 * time.Second
	// maxRulePages bounds the number of Cloudflare list requests in one reconciliation.
	maxRulePages = 100
	// maxResponseBytes bounds each Cloudflare response before JSON decoding.
	maxResponseBytes = 1 << 20
)

// Provider manages blocks in one Cloudflare zone.
type Provider struct {
	// UserAgent is the sender identity supplied by application startup.
	UserAgent string
	// RulesURL points to the zone's IP Access rules endpoint.
	RulesURL string
	// Token authorizes zone firewall changes.
	Token string
	// Client enforces a timeout and disables redirects.
	Client *http.Client
}

// filter identifies a single IPv4 or IPv6 address.
type filter struct {
	// Target selects Cloudflare's address family.
	Target string `json:"target"`
	// Value contains the normalized address.
	Value string `json:"value"`
}

// rule is the subset of the Cloudflare access rule used to verify ownership.
type rule struct {
	// ID is the remote identifier used for removal.
	ID string `json:"id,omitempty"`
	// Mode is block for Warden-managed rules.
	Mode string `json:"mode"`
	// Notes holds the unique Warden decision marker.
	Notes string `json:"notes"`
	// Configuration limits the rule to the desired address.
	Configuration filter `json:"configuration"`
}

// apiError contains the numeric identifier of a Cloudflare error.
type apiError struct {
	// Code identifies the cause reported by the API.
	Code int `json:"code"`
}

// response contains Cloudflare's application status and operation-specific result.
type response struct {
	// Success distinguishes acknowledged operations from API errors.
	Success bool `json:"success"`
	// Errors lists the API errors returned for a rejected request.
	Errors []apiError `json:"errors"`
	// Result contains rules for a list operation.
	Result json.RawMessage `json:"result"`
	// Info describes the pagination of a list response.
	Info pagination `json:"result_info"`
}

// pagination tracks how many result pages the API returned.
type pagination struct {
	// Pages is the final page number.
	Pages int `json:"total_pages"`
}

// Deliver discovers an owned rule before creation or release, including after an interrupted request.
func (p Provider) Deliver(ctx context.Context, d model.Decision) error {
	if !d.State.Valid() {
		return fmt.Errorf("invalid decision state %q", d.State)
	}

	addr, err := netip.ParseAddr(d.IP)
	if err != nil {
		return err
	}

	// Share one budget across pagination, creation and deletion requests.
	timeout := p.Client.Timeout
	if timeout <= 0 {
		timeout = defaultDeliveryTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	target := "ip"

	if addr.Is6() {
		target = "ip6"
	}

	want := rule{
		Mode:  ruleModeBlock,
		Notes: ruleOwnerPrefix + d.ID,
		Configuration: filter{
			Target: target,
			Value:  addr.String(),
		},
	}

	owned, err := p.find(ctx, want)
	if err != nil {
		return err
	}

	if d.State == model.DecisionBanned {
		if len(owned) > 0 {
			return nil
		}

		_, err = p.call(ctx, http.MethodPost, p.RulesURL, want)

		return err
	}

	for _, id := range owned {
		if _, err := p.call(ctx, http.MethodDelete, p.RulesURL+"/"+url.PathEscape(id), nil); err != nil {
			return err
		}
	}

	return nil
}

// find matches exact ownership, mode and address even when the API filters are broader.
func (p Provider) find(ctx context.Context, want rule) (ids []string, err error) {
	query := url.Values{
		"notes":               {want.Notes},
		"configuration.value": {want.Configuration.Value},
		"match":               {"all"},
	}

	for page := 1; ; page++ {
		query.Set("page", fmt.Sprint(page))

		resp, err := p.call(ctx, http.MethodGet, p.RulesURL+"?"+query.Encode(), nil)
		if err != nil {
			return nil, err
		}

		ids, err = resp.appendMatchingIDs(ids, want)
		if err != nil {
			return nil, err
		}

		if resp.Info.Pages < 0 || resp.Info.Pages > maxRulePages {
			return nil, fmt.Errorf("Cloudflare pagination exceeds supported bounds: %d pages", resp.Info.Pages) // nolint:staticcheck
		}

		// Cloudflare can omit pagination metadata for a single-page result.
		if page >= resp.Info.Pages {
			return ids, nil
		}
	}
}

// appendMatchingIDs decodes one page and retains only rules owned by this provider for the requested address.
func (resp response) appendMatchingIDs(ids []string, want rule) ([]string, error) {
	var rules []rule
	if err := json.Unmarshal(resp.Result, &rules); err != nil {
		return nil, err
	}

	for _, candidate := range rules {
		if candidate.matches(want) {
			ids = append(ids, candidate.ID)
		}
	}

	return ids, nil
}

// matches checks all remote ownership and addressing fields before allowing deletion.
func (r rule) matches(want rule) bool {
	return r.ID != "" && // Require a remote rule ID for deletion.
		r.Mode == want.Mode && // Match the requested access rule mode.
		r.Notes == want.Notes && // Match Warden's ownership marker.
		r.Configuration == want.Configuration // Match the exact configuration target and value.
}

// call sends a bounded API request without exposing credentials or remote error bodies to logs.
func (p Provider) call(ctx context.Context, method, endpoint string, body any) (out response, err error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return out, err
		}

		reader = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return out, err
	}

	req.Header.Set("Authorization", "Bearer "+p.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", p.UserAgent)

	resp, err := p.Client.Do(req)
	if err != nil {
		return out, errors.New("Cloudflare transport failed") // nolint:staticcheck
	}

	defer resp.Body.Close() // nolint:errcheck

	return decodeCloudflareResponse(resp)
}

// rejection reports the HTTP status and first available Cloudflare code.
func (r response) rejection(status int) error {
	for _, detail := range r.Errors {
		if detail.Code != 0 {
			return fmt.Errorf("Cloudflare HTTP %d (code %d)", status, detail.Code) // nolint:staticcheck
		}
	}

	return fmt.Errorf("Cloudflare HTTP %d", status) // nolint:staticcheck
}

// decodeCloudflareResponse validates bounded provider responses without exposing remote error bodies.
func decodeCloudflareResponse(resp *http.Response) (out response, err error) {
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return out, errors.New("Cloudflare response read failed") // nolint:staticcheck
	}

	if len(data) > maxResponseBytes {
		return out, fmt.Errorf("Cloudflare response exceeds %d bytes", maxResponseBytes) // nolint:staticcheck
	}

	if err := json.Unmarshal(data, &out); err != nil {
		if !httpkitresponse.IsSuccessfulStatus(resp.StatusCode) {
			return out, out.rejection(resp.StatusCode)
		}

		return out, fmt.Errorf("decode Cloudflare response: %w", err)
	}

	if !httpkitresponse.IsSuccessfulStatus(resp.StatusCode) || !out.Success {
		return out, out.rejection(resp.StatusCode)
	}

	return out, nil
}
