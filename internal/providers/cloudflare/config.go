package cloudflare

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/containeroo/resolver"

	"github.com/gi8lino/keycloak-warden/internal/destinations"
)

// zoneIDLength counts hexadecimal characters in a zone ID.
const zoneIDLength = 32

// Config configures one Cloudflare zone destination.
type Config struct {
	// MaxAttempts limits delivery attempts per revision; omission inherits the default.
	MaxAttempts *int `yaml:"max-attempts"`
	// APIToken authorizes Cloudflare API requests and supports resolver references.
	APIToken string `yaml:"api-token"`
	// ZoneID identifies the Cloudflare zone and supports resolver references.
	ZoneID string `yaml:"zone-id"`
}

// Metadata describes the configured destination without resolving credentials.
func (target Config) Metadata() destinations.Metadata {
	return destinations.Metadata{
		Provider:    "cloudflare",
		Role:        destinations.Enforcement,
		MaxAttempts: target.MaxAttempts,
	}
}

// Validate checks unresolved Cloudflare credentials.
func (target Config) Validate() error {
	if strings.TrimSpace(target.ZoneID) == "" {
		return errors.New("zone-id: value must not be blank")
	}

	if strings.TrimSpace(target.APIToken) == "" {
		return errors.New("api-token: value must not be blank")
	}

	return nil
}

// Build resolves credentials and constructs a Cloudflare enforcement provider.
func (target Config) Build(deps destinations.Dependencies) (destinations.Bound, error) {
	provider, err := buildCloudflare(target, deps.Client, deps.Resolver, deps.UserAgent)
	if err != nil {
		return destinations.Bound{}, err
	}

	identity := destinations.Fingerprint(provider.RulesURL)
	return destinations.Bound{
		Enforcement:       provider,
		Identity:          identity,
		ExclusiveResource: identity,
	}, nil
}

// buildCloudflare resolves zone configuration once before constructing a provider.
func buildCloudflare(
	target Config,
	client *http.Client,
	registry *resolver.Registry,
	userAgent string,
) (Provider, error) {
	zoneID, err := registry.ResolveVariable(target.ZoneID)
	if err != nil {
		return Provider{}, fmt.Errorf("zone-id: %w", err)
	}

	if !validZoneID(zoneID) {
		return Provider{}, errors.New("zone-id: expected a 32-character hexadecimal Cloudflare zone ID")
	}

	token, err := registry.ResolveVariable(target.APIToken)
	if err != nil {
		return Provider{}, fmt.Errorf("api-token: %w", err)
	}

	return Provider{
		RulesURL:  "https://api.cloudflare.com/client/v4/zones/" + strings.ToLower(zoneID) + "/firewall/access_rules/rules",
		Token:     token,
		Client:    client,
		UserAgent: userAgent,
	}, nil
}

// validZoneID checks Cloudflare's canonical 16-byte hexadecimal zone identifier.
func validZoneID(value string) bool {
	if len(value) != zoneIDLength {
		return false
	}

	_, err := hex.DecodeString(value)

	return err == nil
}
