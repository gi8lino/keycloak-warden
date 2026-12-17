// Package bootstrap constructs configured infrastructure and provider instances.
package bootstrap

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/containeroo/resolver"

	"github.com/gi8lino/keycloak-warden/internal/application/enforcement"
	"github.com/gi8lino/keycloak-warden/internal/application/notifications"
	"github.com/gi8lino/keycloak-warden/internal/config"
	"github.com/gi8lino/keycloak-warden/internal/destinations"
)

// defaultClientTimeout limits outbound provider HTTP requests.
const defaultClientTimeout = 5 * time.Second

// Targets contains the resolved, role-separated runtime destinations.
type Targets struct {
	// Enforcement contains providers reconciling desired states.
	Enforcement map[string]enforcement.Target
	// Notifications contains providers delivering occurrences.
	Notifications map[string]notifications.Target
}

// BuildDestinations constructs configured providers and checks exclusive resource ownership.
// Observe-only mode skips enforcement construction and secret resolution entirely.
func BuildDestinations(catalog *destinations.Catalog, delivery config.Delivery, observeOnly bool, version string) (Targets, error) {
	if err := delivery.Validate(); err != nil {
		return Targets{}, err
	}

	deps := providerDependencies(version)
	targets := Targets{
		Enforcement:   make(map[string]enforcement.Target),
		Notifications: make(map[string]notifications.Target),
	}
	// Provider names namespace exclusive resource keys; fingerprints remain unchanged in SQLite.
	owners := make(map[[2]string]string)
	for _, name := range catalog.Names() {
		definition, _ := catalog.Lookup(name)
		metadata := definition.Metadata()
		if observeOnly && metadata.Role == destinations.Enforcement {
			continue
		}

		bound, err := definition.Build(deps)
		if err != nil {
			return Targets{}, fmt.Errorf("target %q: %w", metadata.Provider+"."+name, err)
		}

		if err := registerExclusiveResource(owners, name, metadata, bound); err != nil {
			return Targets{}, err
		}

		if err := targets.add(name, metadata, bound, delivery.AttemptLimit()); err != nil {
			return Targets{}, err
		}
	}
	return targets, nil
}

// registerExclusiveResource prevents two destinations from managing the same provider resource.
func registerExclusiveResource(owners map[[2]string]string, name string, metadata destinations.Metadata, bound destinations.Bound) error {
	if bound.Identity == "" {
		return fmt.Errorf("destination %q: missing routing identity", name)
	}
	if bound.ExclusiveResource == "" {
		return nil
	}

	key := [2]string{metadata.Provider, bound.ExclusiveResource}
	if prior, exists := owners[key]; exists {
		return fmt.Errorf("destinations %q and %q reference the same exclusive %s resource", prior, name, metadata.Provider)
	}
	owners[key] = name

	return nil
}

// add binds the constructed provider to its role and effective delivery budget.
func (targets *Targets) add(name string, metadata destinations.Metadata, bound destinations.Bound, limit int) error {
	if metadata.MaxAttempts != nil {
		limit = *metadata.MaxAttempts
	}
	switch metadata.Role {
	case destinations.Enforcement:
		if bound.Enforcement == nil || bound.Notification != nil {
			return fmt.Errorf("destination %q: invalid enforcement provider", name)
		}
		targets.Enforcement[name] = enforcement.Target{
			Provider:    bound.Enforcement,
			Identity:    bound.Identity,
			MaxAttempts: limit,
		}
	case destinations.Notification:
		if bound.Notification == nil || bound.Enforcement != nil {
			return fmt.Errorf("destination %q: invalid notification provider", name)
		}
		targets.Notifications[name] = notifications.Target{
			Provider:     bound.Notification,
			Identity:     bound.Identity,
			MaxAttempts:  limit,
			SendResolved: metadata.SendResolved,
		}
	default:
		return fmt.Errorf("destination %q: invalid role %q", name, metadata.Role)
	}

	return nil
}

// providerDependencies constructs the common bounded transport and value resolver.
func providerDependencies(version string) destinations.Dependencies {
	client := &http.Client{
		Timeout:       defaultClientTimeout,
		CheckRedirect: noRedirect,
	}

	registry := resolver.NewDefaultRegistry(
		resolver.WithEmptyValuePolicy(resolver.RejectBlank),
		resolver.WithUnknownSchemePolicy(resolver.ErrorOnUnknown),
	)

	return destinations.Dependencies{
		Client:    client,
		UserAgent: providerUserAgent(version),
		Resolver:  registry,
	}
}

// noRedirect prevents credentials from being forwarded to another endpoint.
func noRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

// providerUserAgent formats build metadata once for every outbound provider.
func providerUserAgent(version string) string {
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	if version == "" {
		version = "dev"
	}
	return "warden/" + version
}
