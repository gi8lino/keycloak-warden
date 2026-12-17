// Package rules provides Warden's embedded built-in detection rule catalog.
package rules

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"

	"github.com/gi8lino/keycloak-warden/internal/application/detection"
)

// files contains the YAML definitions shipped with the executable.
//
//go:embed *.yaml
var files embed.FS

// Prefix reserves the namespace for bundled detection rules.
const Prefix = "builtin."

// IsBuiltin reports whether name uses the reserved built-in namespace.
// It does not check whether the named rule exists.
func IsBuiltin(name string) bool {
	return strings.HasPrefix(name, Prefix)
}

// Names discovers the sorted names of all embedded rule definitions.
func Names() ([]string, error) {
	entries, err := fs.ReadDir(files, ".")
	if err != nil {
		return nil, fmt.Errorf("read built-in rules: %w", err)
	}

	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".yaml") {
			names = append(names, Prefix+strings.TrimSuffix(entry.Name(), ".yaml"))
		}
	}

	slices.Sort(names)

	return names, nil
}

// Load decodes and validates an independent copy of a named built-in rule.
func Load(name string) (detection.Rule, error) {
	stem, ok := strings.CutPrefix(name, Prefix)
	if !ok || stem == "" || strings.ContainsAny(stem, "/\\") {
		return detection.Rule{}, fmt.Errorf("unknown built-in rule %q", name)
	}

	body, err := fs.ReadFile(files, stem+".yaml")
	if errors.Is(err, fs.ErrNotExist) {
		return detection.Rule{}, fmt.Errorf("unknown built-in rule %q", name)
	}

	if err != nil {
		return detection.Rule{}, fmt.Errorf("read built-in rule %q: %w", name, err)
	}

	return decodeBuiltin(name, body)
}

// decodeBuiltin accepts one strict YAML document and validates the embedded policy.
func decodeBuiltin(name string, body []byte) (detection.Rule, error) {
	loader, err := yaml.NewLoader(bytes.NewReader(body), yaml.WithKnownFields(), yaml.WithUniqueKeys())
	if err != nil {
		return detection.Rule{}, fmt.Errorf("initialize built-in rule %q: %w", name, err)
	}

	var rule detection.Rule

	if err := loader.Load(&rule); err != nil {
		return detection.Rule{}, fmt.Errorf("decode built-in rule %q: %w", name, err)
	}

	if err := loader.Load(new(any)); !errors.Is(err, io.EOF) {
		return detection.Rule{}, fmt.Errorf("built-in rule %q: expected one YAML document", name)
	}

	rule.Name = name

	if err := rule.Validate(); err != nil {
		return detection.Rule{}, fmt.Errorf("built-in rule %q: %w", name, err)
	}

	return rule, nil
}
