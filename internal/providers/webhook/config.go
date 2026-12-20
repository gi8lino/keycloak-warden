package webhook

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/containeroo/notifykit/response"
	"github.com/containeroo/notifykit/templates"
	"github.com/containeroo/resolver"
	"golang.org/x/net/http/httpguts"

	"github.com/gi8lino/keycloak-warden/internal/destinations"
	"github.com/gi8lino/keycloak-warden/internal/urlpolicy"
)

// Config configures an outbound HTTP destination.
type Config struct {
	// Preset selects an embedded notification integration.
	Preset string `yaml:"preset"`
	// Role selects the webhook payload contract: notification (default) or enforcement.
	Role destinations.Role `yaml:"role"`
	// SendResolved enables notification of effective timed ban releases.
	SendResolved bool `yaml:"send-resolved"`
	// MaxAttempts limits delivery attempts per revision or incident; omission inherits the default.
	MaxAttempts *int `yaml:"max-attempts"`
	// URL is the resolvable outbound webhook endpoint.
	URL string `yaml:"url"`
	// Headers maps literal HTTP header names to resolvable values.
	Headers map[string]string `yaml:"headers"`
	// BodyTemplate optionally resolves to a Go text/template for the JSON request body.
	// When unset, the destination uses its default payload format.
	BodyTemplate string `yaml:"body-template"`
	// TemplateVars maps template-visible names to destination-specific resolver values.
	TemplateVars map[string]string `yaml:"template-vars"`
	// Response optionally overrides accepted HTTP statuses and validates response bodies.
	// A nil response accepts HTTP 2xx.
	Response *ResponseConfig `yaml:"response"`
}

// Metadata describes the webhook's selected payload role without resolving values.
func (target Config) Metadata() destinations.Metadata {
	role := destinations.Notification
	if target.Role != "" {
		role = target.Role
	}
	return destinations.Metadata{
		Provider:     "webhook",
		Role:         role,
		MaxAttempts:  target.MaxAttempts,
		SendResolved: target.SendResolved,
	}
}

// Validate checks unresolved endpoint settings and header names.
func (target Config) Validate() error {
	target, err := target.withPreset()
	if err != nil {
		return err
	}

	role := target.Metadata().Role
	if !role.Valid() {
		return errors.New("role must be notification or enforcement")
	}

	if target.SendResolved && role != destinations.Notification {
		return errors.New("send-resolved requires notification role")
	}

	if strings.TrimSpace(target.URL) == "" {
		return errors.New("url: value must not be blank")
	}

	if err := target.validateTemplate(); err != nil {
		return err
	}

	if target.Response != nil {
		if _, err := target.Response.Rule(); err != nil {
			return fmt.Errorf("response: %w", err)
		}
	}

	return validateHeaders(target.Headers)
}

// validateHeaderName accepts HTTP token names except Warden's JSON Content-Type.
func validateHeaderName(name string) error {
	if !httpguts.ValidHeaderFieldName(name) {
		return errors.New("invalid HTTP header name")
	}

	if strings.EqualFold(name, "Content-Type") {
		return errors.New("Content-Type is reserved for application/json")
	}

	return nil
}

// Build constructs the typed webhook provider for its configured role.
func (target Config) Build(deps destinations.Dependencies) (destinations.Bound, error) {
	target, err := target.withPreset()
	if err != nil {
		return destinations.Bound{}, err
	}

	switch target.Metadata().Role {
	case destinations.Enforcement:
		provider, err := buildWebhook(target, deps.Client, deps.Resolver, deps.UserAgent, decisionSamples()...)
		if err != nil {
			return destinations.Bound{}, err
		}
		return destinations.Bound{
			Enforcement: provider,
			Identity:    webhookIdentity(provider),
		}, nil
	case destinations.Notification:
		samples := notificationSamples()
		if target.SendResolved {
			samples = append(samples, expirySamples()...)
		}
		provider, err := buildWebhook(target, deps.Client, deps.Resolver, deps.UserAgent, samples...)
		if err != nil {
			return destinations.Bound{}, err
		}
		return destinations.Bound{
			Notification: provider,
			Identity:     webhookIdentity(provider),
		}, nil
	default:
		return destinations.Bound{}, errors.New("role must be notification or enforcement")
	}
}

// buildWebhook resolves shared endpoint settings and validates representative payloads.
func buildWebhook[T any](
	target Config,
	client *http.Client,
	registry *resolver.Registry,
	userAgent string,
	samples ...T,
) (Provider[T], error) {
	endpoint, err := resolveWebhookURL(registry, target.URL)
	if err != nil {
		return Provider[T]{}, err
	}

	headers, err := resolveWebhookHeaders(registry, target.Headers)
	if err != nil {
		return Provider[T]{}, err
	}

	bodyTemplate, err := parseWebhookBodyTemplate(registry, target.BodyTemplate)
	if err != nil {
		return Provider[T]{}, err
	}

	vars, err := resolveTemplateVars(registry, target.TemplateVars)
	if err != nil {
		return Provider[T]{}, err
	}

	if err := target.validateRequired(headers, vars); err != nil {
		return Provider[T]{}, err
	}

	var responseRule *response.Rule
	if target.Response != nil {
		rule, err := target.Response.Rule()
		if err != nil {
			return Provider[T]{}, fmt.Errorf("response: %w", err)
		}

		responseRule = &rule
	}

	provider := Provider[T]{
		Target:       NewTarget(endpoint, headers, client, responseRule, userAgent),
		Template:     bodyTemplate,
		TemplateVars: vars,
	}

	if err := provider.ValidatePayloads(samples...); err != nil {
		return Provider[T]{}, fmt.Errorf("body-template: %w", err)
	}

	return provider, nil
}

// resolveTemplateVars resolves only the variables explicitly configured for this destination.
func resolveTemplateVars(registry *resolver.Registry, configured map[string]string) (map[string]string, error) {
	vars := make(map[string]string, len(configured))

	for _, name := range slices.Sorted(maps.Keys(configured)) {
		if strings.TrimSpace(name) == "" {
			return nil, errors.New("template-vars: variable name must not be blank")
		}

		value, err := registry.ResolveVariable(configured[name])
		if err != nil {
			return nil, fmt.Errorf("template-vars %q: %w", name, err)
		}

		vars[name] = value
	}

	return vars, nil
}

// resolveWebhookURL resolves and validates a webhook endpoint.
// Literal HTTP(S) URLs are supported alongside resolver references.
func resolveWebhookURL(
	registry *resolver.Registry,
	reference string,
) (string, error) {
	if strings.HasPrefix(reference, "https://") || strings.HasPrefix(reference, "http://") {
		// HTTP(S) URL schemes are not resolver schemes; treat them as literals.
		reference = "literal:" + reference
	}

	endpoint, err := registry.ResolveVariable(reference)
	if err != nil {
		return "", fmt.Errorf("url: %w", err)
	}

	u, err := url.Parse(endpoint)
	if err != nil || !allowedWebhook(u) {
		return "", errors.New("url: expected HTTPS webhook URL (HTTP allowed on loopback)")
	}

	return endpoint, nil
}

// allowedWebhook checks webhook-specific URL restrictions and the shared transport policy.
func allowedWebhook(u *url.URL) bool {
	return u != nil && // Require a parsed URL.
		u.Hostname() != "" && // Require a destination host.
		u.User == nil && // Reject embedded credentials.
		u.Fragment == "" && // Reject fragments, which are not sent to the receiver.
		urlpolicy.AllowedTransport(u) // Require HTTPS or explicitly allowed loopback HTTP.
}

// resolveWebhookHeaders resolves and validates configured HTTP headers.
func resolveWebhookHeaders(
	registry *resolver.Registry,
	configuredHeaders map[string]string,
) (map[string]string, error) {
	headers := make(map[string]string, len(configuredHeaders))

	for _, name := range slices.Sorted(maps.Keys(configuredHeaders)) {
		value, err := registry.ResolveVariable(configuredHeaders[name])
		if err != nil {
			return nil, fmt.Errorf("headers %s: %w", name, err)
		}

		if !httpguts.ValidHeaderFieldValue(value) {
			return nil, fmt.Errorf("headers %q: invalid HTTP header value", name)
		}

		headers[http.CanonicalHeaderKey(name)] = value
	}

	return headers, nil
}

// parseWebhookBodyTemplate resolves and parses the configured body template.
func parseWebhookBodyTemplate(
	registry *resolver.Registry,
	reference string,
) (*templates.Template, error) {
	if reference == "" {
		return nil, nil
	}

	source, err := registry.ResolveVariable(reference)
	if err != nil {
		return nil, fmt.Errorf("body-template: %w", err)
	}

	bodyTemplate, err := templates.ParseTemplate(
		"webhook-body",
		source,
		templates.WithDefaultFuncs(),
	)
	if err != nil {
		return nil, fmt.Errorf("body-template: %w", err)
	}

	return bodyTemplate, nil
}

// webhookIdentity includes routing variables as well as the endpoint; credentials stay rotatable.
func webhookIdentity[T any](provider Provider[T]) string {
	// Encoding a map of strings is deterministic and cannot fail.
	encoded, _ := json.Marshal(provider.TemplateVars)

	return destinations.Fingerprint(provider.Target.URL + "\x00" + string(encoded))
}

// validateHeaders rejects invalid, duplicate and blank unresolved header values.
func validateHeaders(headers map[string]string) error {
	seen := make(map[string]struct{}, len(headers))
	for _, header := range slices.Sorted(maps.Keys(headers)) {
		if err := validateHeaderName(header); err != nil {
			return fmt.Errorf("headers %q: %w", header, err)
		}

		canonical := http.CanonicalHeaderKey(header)

		if _, exists := seen[canonical]; exists {
			return fmt.Errorf("headers %q: duplicate header name", header)
		}

		seen[canonical] = struct{}{}

		if strings.TrimSpace(headers[header]) == "" {
			return fmt.Errorf("headers %s: value must not be blank", header)
		}
	}

	return nil
}

// validateTemplate checks the unresolved body template and its variable configuration.
func (target Config) validateTemplate() error {
	if target.BodyTemplate != "" && strings.TrimSpace(target.BodyTemplate) == "" {
		return errors.New("body-template: value must not be blank")
	}

	if len(target.TemplateVars) > 0 && target.BodyTemplate == "" {
		return errors.New("template-vars requires body-template")
	}

	return nil
}
