package client

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"time"

	"github.com/containeroo/httpkit/prefix"

	"github.com/gi8lino/keycloak-warden/internal/urlpolicy"
)

const (
	// DefaultMaxResponseBytes limits successful administrative API responses to one MiB.
	DefaultMaxResponseBytes = 1 << 20
	// DefaultRequestTimeout bounds ordinary administrative HTTP requests.
	DefaultRequestTimeout = 10 * time.Second
	// DefaultMaintenanceTimeout exceeds the server's 30-second maintenance deadline.
	DefaultMaintenanceTimeout = 35 * time.Second
)

// ValidateMaxResponseBytes validates the response size limit (default: 1 MiB).
// The limit must be positive and leave room for one extra byte to detect
// oversized responses without integer overflow.
func ValidateMaxResponseBytes(limit int) error {
	if limit <= 0 || int64(limit) == math.MaxInt64 {
		return errors.New("maximum response bytes must be positive and less than MaxInt64")
	}

	return nil
}

// parseApplicationURL validates and normalizes an administrative API base URL.
func parseApplicationURL(address string, allowInsecureHTTP bool) (*url.URL, error) {
	parsed, err := url.Parse(address)
	if err != nil {
		return nil, fmt.Errorf("invalid application-url: %w", err)
	}

	if !isValidBaseURL(parsed) {
		return nil, errors.New("application-url must have a host and no credentials, query, fragment, or encoded path")
	}

	// The opt-in permits remote HTTP only, never other unsupported schemes.
	if !urlpolicy.AllowedTransport(parsed) && (!allowInsecureHTTP || parsed.Scheme != "http") {
		return nil, errors.New("application-url requires HTTPS unless connecting to loopback")
	}

	if err := prefix.ValidateRoutePrefix(parsed.Path); err != nil {
		return nil, fmt.Errorf("invalid application-url route prefix: %w", err)
	}

	parsed.Path = prefix.NormalizeRoutePrefix(parsed.Path)

	return parsed, nil
}

// isValidBaseURL rejects URL components unrelated to the administrative API base path.
func isValidBaseURL(u *url.URL) bool {
	return u.Hostname() != "" && // Require a destination host.
		u.User == nil && // Reject embedded credentials.
		u.Opaque == "" && // Require a hierarchical URL.
		u.Fragment == "" && // Reject a client-side fragment.
		u.RawQuery == "" && // Reject a base query.
		!u.ForceQuery && // Reject even an empty explicit query marker.
		u.RawPath == "" && // Reject a separate encoded path representation.
		u.EscapedPath() == u.Path // Reject paths that require escaping.
}
