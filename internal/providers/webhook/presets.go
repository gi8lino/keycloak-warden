package webhook

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"sync"

	"github.com/containeroo/notifykit/presets"

	"github.com/gi8lino/keycloak-warden/internal/destinations"
)

// presetFiles contains notification payloads and the variants sharing each payload.
//
//go:embed presets
var presetFiles embed.FS

// builtinPresets parses immutable definitions once, without resolving credentials.
var builtinPresets = sync.OnceValues(loadPresets)

// preset describes one notification integration.
type preset struct {
	// URL defaults to the provider API when fixed.
	URL string `yaml:"url"`
	// Response defines the provider's default acknowledgement rule.
	Response *ResponseConfig `yaml:"response"`
	// RequiredHeaders names mandatory HTTP headers.
	RequiredHeaders []string `yaml:"required-headers"`
	// RequiredVars names mandatory template variables.
	RequiredVars []string `yaml:"required-vars"`
	// body holds the shared notification template.
	body string
}

// loadPresets indexes provider variants by their public YAML reference.
func loadPresets() (map[string]preset, error) {
	bundles, err := presets.Load[map[string]preset]([]fs.FS{presetFiles}, "presets", nil)
	if err != nil {
		return nil, err
	}

	result := make(map[string]preset)
	for _, bundle := range bundles {
		for name, p := range bundle.Metadata {
			key := "builtin:" + name
			if _, exists := result[key]; exists {
				return nil, fmt.Errorf("duplicate webhook preset %q", key)
			}
			p.body = bundle.Body
			result[key] = p
		}
	}
	return result, nil
}

// withPreset fills omitted settings without modifying the caller's configuration.
func (target Config) withPreset() (Config, error) {
	if target.Preset == "" {
		return target, nil
	}
	if target.Metadata().Role != destinations.Notification {
		return Config{}, errors.New("preset requires notification role")
	}

	catalog, err := builtinPresets()
	if err != nil {
		return Config{}, err
	}

	p, ok := catalog[target.Preset]
	if !ok {
		return Config{}, fmt.Errorf("unknown webhook preset %q", target.Preset)
	}

	if target.URL == "" {
		target.URL = p.URL
	}
	if target.Response == nil {
		target.Response = p.Response
	}
	if target.BodyTemplate == "" {
		target.BodyTemplate = "literal:" + p.body
	}
	return target, nil
}

// validateRequired checks the resolved values without exposing credentials in errors.
func (target Config) validateRequired(headers, vars map[string]string) error {
	if target.Preset == "" {
		return nil
	}

	catalog, err := builtinPresets()
	if err != nil {
		return err
	}

	p := catalog[target.Preset]
	for _, name := range p.RequiredHeaders {
		if strings.TrimSpace(headers[http.CanonicalHeaderKey(name)]) == "" {
			return fmt.Errorf("%s requires header %s", target.Preset, name)
		}
	}
	for _, name := range p.RequiredVars {
		if strings.TrimSpace(vars[name]) == "" {
			return fmt.Errorf("%s requires template-vars.%s", target.Preset, name)
		}
	}
	return nil
}
