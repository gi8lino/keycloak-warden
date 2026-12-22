package destinations

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"unicode"

	"github.com/gi8lino/keycloak-warden/pkg/model"
)

// maxNameBytes bounds destination names.
const maxNameBytes = 128

// Catalog indexes validated named definitions across all provider types.
// Populate it during startup, then treat it and its definitions as read-only.
type Catalog struct {
	// definitions holds unresolved definitions by globally unique name.
	definitions map[string]Definition
}

// NewCatalog creates an empty destination catalog.
func NewCatalog() *Catalog {
	return &Catalog{definitions: make(map[string]Definition)}
}

// Register validates and adds one named definition.
func (c *Catalog) Register(name string, definition Definition) error {
	if definition == nil {
		return fmt.Errorf("destination %q: missing definition", name)
	}

	metadata := definition.Metadata()
	id := metadata.Provider + "." + name

	if _, exists := c.definitions[name]; exists {
		return fmt.Errorf("duplicate destination name %q", name)
	}

	if err := validateName(name); err != nil {
		return fmt.Errorf("target %q: %w", id, err)
	}

	if metadata.Provider == "" {
		return fmt.Errorf("target %q: provider must not be empty", id)
	}

	if !metadata.Role.Valid() {
		return fmt.Errorf("target %q: role must be notification or enforcement", id)
	}

	if metadata.SendResolved && metadata.Role != Notification {
		return fmt.Errorf("target %q: send-resolved requires notification role", id)
	}

	if err := ValidateMaxAttempts(metadata.MaxAttempts); err != nil {
		return fmt.Errorf("target %q: %w", id, err)
	}

	if err := definition.Validate(); err != nil {
		return fmt.Errorf("target %q: %w", id, err)
	}

	c.definitions[name] = definition

	return nil
}

// Names returns all registered names in alphabetical order.
func (c *Catalog) Names() []string {
	return slices.Sorted(maps.Keys(c.definitions))
}

// NamesFor returns the names supporting a particular role in alphabetical order.
func (c *Catalog) NamesFor(role Role) []string {
	var names []string
	for _, name := range c.Names() {
		if c.definitions[name].Metadata().Role == role {
			names = append(names, name)
		}
	}

	return names
}

// Lookup retrieves a validated definition by its configured name.
func (c *Catalog) Lookup(name string) (Definition, bool) {
	definition, ok := c.definitions[name]
	return definition, ok
}

// Items exposes safe metadata in deterministic name order.
func (c *Catalog) Items() []model.Destination {
	items := make([]model.Destination, 0, len(c.definitions))

	for _, name := range c.Names() {
		metadata := c.definitions[name].Metadata()
		items = append(items, model.Destination{
			Name:     name,
			Provider: metadata.Provider,
			Role:     string(metadata.Role),
		})
	}

	return items
}

// ValidateReferences checks a unique list of names against the required role.
func (c *Catalog) ValidateReferences(scope string, names []string, role Role) error {
	seen := make(map[string]struct{}, len(names))

	for _, name := range names {
		if _, exists := seen[name]; exists {
			return fmt.Errorf("%s: duplicate destination %q", scope, name)
		}

		seen[name] = struct{}{}
		definition, ok := c.Lookup(name)
		if !ok {
			return fmt.Errorf("%s: unknown destination %q", scope, name)
		}

		if definition.Metadata().Role != role {
			return fmt.Errorf("%s: destination %q requires role %q", scope, name, role)
		}
	}

	return nil
}

// validateName rejects invalid named destination identifiers.
func validateName(name string) error {
	if name == "" {
		return errors.New("name must not be empty")
	}

	if len(name) > maxNameBytes {
		return errors.New("name must not exceed 128 bytes")
	}

	for _, r := range name {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("name must not contain whitespace or control characters")
		}
	}

	return nil
}

// ValidateMaxAttempts rejects explicit limits that cannot allow an initial attempt.
func ValidateMaxAttempts(limit *int) error {
	if limit != nil && *limit < 1 {
		return errors.New("max-attempts must be at least 1")
	}

	return nil
}
