// Package destinations describes configured destinations independently of provider implementations.
package destinations

import (
	"net/http"

	"github.com/containeroo/resolver"

	"github.com/gi8lino/keycloak-warden/internal/application/enforcement"
	"github.com/gi8lino/keycloak-warden/internal/application/notifications"
)

// Role identifies the payload contract of a destination.
type Role string

const (
	// Enforcement destinations reconcile desired ban states.
	Enforcement Role = "enforcement"
	// Notification destinations send immutable occurrences.
	Notification Role = "notification"
)

// Valid reports whether the role identifies a supported destination capability.
func (r Role) Valid() bool {
	switch r {
	case Enforcement, Notification:
		return true
	default:
		return false
	}
}

// Metadata describes an unresolved definition without exposing secrets.
type Metadata struct {
	// Provider identifies the configured provider type.
	Provider string
	// Role selects the destination's payload contract.
	Role Role
	// MaxAttempts optionally overrides the shared attempt limit.
	MaxAttempts *int
	// SendResolved opts a notification destination into timed release occurrences.
	SendResolved bool
}

// Dependencies supplies common transport and value resolution to provider construction.
type Dependencies struct {
	// UserAgent identifies the running build in every provider request.
	UserAgent string
	// Client owns HTTP timeout and redirect policy.
	Client *http.Client
	// Resolver resolves configured endpoint values and credentials.
	Resolver *resolver.Registry
}

// Definition describes and constructs one configured destination.
type Definition interface {
	// Metadata returns the unresolved destination's safe routing metadata.
	Metadata() Metadata
	// Validate checks provider-specific configuration without resolving values.
	Validate() error
	// Build resolves configuration and constructs the runtime provider.
	Build(Dependencies) (Bound, error)
}

// Bound contains a resolved provider and its resource identity.
// Exactly one runtime provider must be present, matching the definition's role.
type Bound struct {
	// Enforcement reconciles desired ban state.
	Enforcement enforcement.Provider
	// Notification sends occurrences.
	Notification notifications.Provider
	// Identity is the persisted, credential-independent routing fingerprint.
	Identity string
	// ExclusiveResource optionally identifies a resource that cannot be managed twice
	// by destinations of the same provider type.
	ExclusiveResource string
}
