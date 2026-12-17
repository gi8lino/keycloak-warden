package bootstrap

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gi8lino/keycloak-warden/internal/application/enforcement"
	"github.com/gi8lino/keycloak-warden/internal/config"
	"github.com/gi8lino/keycloak-warden/internal/destinations"
	"github.com/gi8lino/keycloak-warden/internal/providers/cloudflare"
	"github.com/gi8lino/keycloak-warden/internal/providers/webhook"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

func TestDestinations(t *testing.T) {
	t.Parallel()

	t.Run("uses globally unique destination names", func(t *testing.T) {
		t.Parallel()

		providers, names, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"firewall": {
					Role: "enforcement",
					URL:  "https://example.org/a",
				},
				"ops": {
					Role: "enforcement",
					URL:  "https://example.org/b",
				},
			},
			Cloudflare: map[string]cloudflare.Config{
				"edge": {
					ZoneID:   strings.Repeat("a", 32),
					APIToken: "token",
				},
			},
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"edge", "firewall", "ops"}, names)
		assert.IsType(t, webhook.Provider[model.Decision]{}, providers["firewall"].Provider)
		assert.IsType(t, webhook.Provider[model.Decision]{}, providers["ops"].Provider)
		assert.IsType(t, cloudflare.Provider{}, providers["edge"].Provider)
	})

	t.Run("rejects duplicate names across providers", func(t *testing.T) {
		t.Parallel()

		_, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"edge": {
					Role: "enforcement",
					URL:  "https://example.org/a",
				},
			},
			Cloudflare: map[string]cloudflare.Config{
				"edge": {
					ZoneID:   strings.Repeat("a", 32),
					APIToken: "token",
				},
			},
		})

		require.ErrorContains(t, err, `duplicate destination name "edge"`)
	})

	t.Run("supports custom names and dot-separated identifiers", func(t *testing.T) {
		t.Parallel()

		providers, names, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"custom-name-a": {
					Role: "enforcement",
					URL:  "https://example.org/a",
				},
				"custom.name-b": {
					Role: "enforcement",
					URL:  "https://example.org/b",
				},
			},
			Cloudflare: map[string]cloudflare.Config{
				"primary-domain": {ZoneID: strings.Repeat("a", 32), APIToken: "token"},
				"backup-domain":  {ZoneID: strings.Repeat("b", 32), APIToken: "token"},
			},
		})
		require.NoError(t, err)
		assert.Equal(t, []string{
			"backup-domain", "custom-name-a",
			"custom.name-b", "primary-domain",
		}, names)
		assert.IsType(t, webhook.Provider[model.Decision]{}, providers["custom-name-a"].Provider)
		assert.IsType(t, webhook.Provider[model.Decision]{}, providers["custom.name-b"].Provider)
		assert.IsType(t, cloudflare.Provider{}, providers["primary-domain"].Provider)
	})

	t.Run("rejects empty webhook target name", func(t *testing.T) {
		t.Parallel()

		assertInvalidWebhookTargetName(t, "")
	})

	t.Run("rejects whitespace-only webhook target name", func(t *testing.T) {
		t.Parallel()

		assertInvalidWebhookTargetName(t, "  ")
	})

	t.Run("rejects padded webhook target name", func(t *testing.T) {
		t.Parallel()

		assertInvalidWebhookTargetName(t, " padded")
	})

	t.Run("rejects webhook target name containing spaces", func(t *testing.T) {
		t.Parallel()

		assertInvalidWebhookTargetName(t, "foo bar")
	})

	t.Run("rejects webhook target name containing a newline", func(t *testing.T) {
		t.Parallel()

		assertInvalidWebhookTargetName(t, "foo\nbar")
	})

	t.Run("accepts slashes in webhook target names", func(t *testing.T) {
		t.Parallel()

		providers, names, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"ops/alerts": {
					Role: "enforcement",
					URL:  "https://example.org/events",
				},
			},
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"ops/alerts"}, names)
		assert.IsType(t, webhook.Provider[model.Decision]{}, providers["ops/alerts"].Provider)
	})

	t.Run("accepts slashes in cloudflare target names", func(t *testing.T) {
		t.Parallel()

		providers, names, err := buildEnforcement(config.Destinations{Cloudflare: map[string]cloudflare.Config{
			"primary/zone": {ZoneID: strings.Repeat("a", 32), APIToken: "token"},
		}})
		require.NoError(t, err)
		assert.Equal(t, []string{"primary/zone"}, names)
		assert.IsType(t, cloudflare.Provider{}, providers["primary/zone"].Provider)
	})
}

// assertInvalidWebhookTargetName checks that invalid destination identifiers fail validation.
func assertInvalidWebhookTargetName(t *testing.T, name string) {
	t.Helper()

	_, _, err := buildEnforcement(config.Destinations{
		Webhook: map[string]webhook.Config{
			name: {
				Role: "enforcement",
				URL:  "https://example.org",
			},
		},
	})

	require.ErrorContains(t, err, "name")
}

func TestResolveWebhookURL(t *testing.T) {
	t.Parallel()

	t.Run("accepts literal HTTPS URL", func(t *testing.T) {
		t.Parallel()

		assertResolvedWebhookURL(t, "https://example.org/events?key=a:b", "https://example.org/events?key=a:b")
	})

	t.Run("accepts literal loopback HTTP URL", func(t *testing.T) {
		t.Parallel()

		assertResolvedWebhookURL(t, "http://127.0.0.1:8090/header", "http://127.0.0.1:8090/header")
	})

	t.Run("accepts explicit literal reference", func(t *testing.T) {
		t.Parallel()

		assertResolvedWebhookURL(t, "literal:https://example.org/events", "https://example.org/events")
	})

	t.Run("rejects unknown URL reference scheme", func(t *testing.T) {
		t.Parallel()

		_, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"edge": {
					Role: "enforcement",
					URL:  "htps://example.org/events",
				},
			},
		})

		require.ErrorContains(t, err, `url: resolver: not found`)
	})
}

// assertResolvedWebhookURL checks the effective URL of a constructed webhook provider.
func assertResolvedWebhookURL(t *testing.T, reference, want string) {
	t.Helper()

	providers, _, err := buildEnforcement(config.Destinations{
		Webhook: map[string]webhook.Config{
			"edge": {
				Role: "enforcement",
				URL:  reference,
			},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, want, providers["edge"].Provider.(webhook.Provider[model.Decision]).Target.URL)
}

// TestDestinationsValueResolution verifies resolved URLs, headers, and Cloudflare values.
func TestDestinationsValueResolution(t *testing.T) {
	t.Setenv("WARDEN_TEST_CF_PRIMARY_ZONE", strings.Repeat("a", 32))
	t.Setenv("WARDEN_TEST_CF_PRIMARY_TOKEN", "primary-token")
	t.Setenv("WARDEN_TEST_WEBHOOK_URL", "https://hooks.example.com/warden")
	t.Setenv("WARDEN_TEST_WEBHOOK_HEADER", "Bearer secret")
	zoneFile := filepath.Join(t.TempDir(), "zone-id")
	secretFile := filepath.Join(t.TempDir(), "token")
	headerFile := filepath.Join(t.TempDir(), "header")
	require.NoError(t, os.WriteFile(zoneFile, []byte(strings.Repeat("b", 32)+"\n"), 0o600))
	require.NoError(t, os.WriteFile(secretFile, []byte(" secondary-token \r\n"), 0o600))
	require.NoError(t, os.WriteFile(headerFile, []byte("file-header-value\n"), 0o600))

	providers, names, err := buildEnforcement(config.Destinations{
		Webhook: map[string]webhook.Config{
			"notification": {
				Role: "enforcement",
				URL:  "env:WARDEN_TEST_WEBHOOK_URL",
				Headers: map[string]string{
					"Authorization": "env:WARDEN_TEST_WEBHOOK_HEADER",
					"X-API-Key":     "secret:" + headerFile,
					"X-Source":      "literal:custom:source",
				},
			},
		},
		Cloudflare: map[string]cloudflare.Config{
			"primary":   {ZoneID: "env:WARDEN_TEST_CF_PRIMARY_ZONE", APIToken: "env:WARDEN_TEST_CF_PRIMARY_TOKEN"},
			"secondary": {ZoneID: "secret:" + zoneFile, APIToken: "secret:" + secretFile},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"notification", "primary", "secondary"}, names)
	assert.Equal(t, "primary-token", providers["primary"].Provider.(cloudflare.Provider).Token)
	assert.Contains(t, providers["primary"].Provider.(cloudflare.Provider).RulesURL, strings.Repeat("a", 32))
	assert.Equal(t, " secondary-token ", providers["secondary"].Provider.(cloudflare.Provider).Token)
	assert.Contains(t, providers["secondary"].Provider.(cloudflare.Provider).RulesURL, strings.Repeat("b", 32))

	p := providers["notification"].Provider.(webhook.Provider[model.Decision])

	assert.Equal(t, "https://hooks.example.com/warden", p.Target.URL)
	assert.Equal(t, "Bearer secret", p.Target.Headers["Authorization"])
	assert.Equal(t, "file-header-value", p.Target.Headers["X-Api-Key"])
	assert.Equal(t, "custom:source", p.Target.Headers["X-Source"])

	// Resolved values are snapshots, not dynamically looked up on delivery.
	t.Setenv("WARDEN_TEST_WEBHOOK_HEADER", "different")

	assert.Equal(t, "Bearer secret", p.Target.Headers["Authorization"])
}

// TestDestinationsInvalidReferences verifies field-specific errors for every resolvable setting.
func TestDestinationsInvalidReferences(t *testing.T) {
	t.Setenv("WARDEN_TEST_EMPTY", "")
	t.Setenv("WARDEN_TEST_BLANK", " \t ")

	t.Run("rejects empty API token", func(t *testing.T) {
		assertInvalidAPIToken(t, "")
	})

	t.Run("rejects empty webhook URL", func(t *testing.T) {
		assertInvalidWebhookURL(t, "")
	})

	t.Run("rejects empty webhook header", func(t *testing.T) {
		assertInvalidWebhookHeader(t, "")
	})

	t.Run("rejects empty zone ID", func(t *testing.T) {
		assertInvalidZoneID(t, "")
	})

	t.Run("rejects blank API token", func(t *testing.T) {
		assertInvalidAPIToken(t, "  ")
	})

	t.Run("rejects blank webhook URL", func(t *testing.T) {
		assertInvalidWebhookURL(t, "  ")
	})

	t.Run("rejects blank webhook header", func(t *testing.T) {
		assertInvalidWebhookHeader(t, "  ")
	})

	t.Run("rejects blank zone ID", func(t *testing.T) {
		assertInvalidZoneID(t, "  ")
	})

	t.Run("rejects empty environment variable API token", func(t *testing.T) {
		assertInvalidAPIToken(t, "env:WARDEN_TEST_EMPTY")
	})

	t.Run("rejects empty environment variable webhook URL", func(t *testing.T) {
		assertInvalidWebhookURL(t, "env:WARDEN_TEST_EMPTY")
	})

	t.Run("rejects empty environment variable webhook header", func(t *testing.T) {
		assertInvalidWebhookHeader(t, "env:WARDEN_TEST_EMPTY")
	})

	t.Run("rejects empty environment variable zone ID", func(t *testing.T) {
		assertInvalidZoneID(t, "env:WARDEN_TEST_EMPTY")
	})

	t.Run("rejects blank environment variable API token", func(t *testing.T) {
		assertInvalidAPIToken(t, "env:WARDEN_TEST_BLANK")
	})

	t.Run("rejects blank environment variable webhook URL", func(t *testing.T) {
		assertInvalidWebhookURL(t, "env:WARDEN_TEST_BLANK")
	})

	t.Run("rejects blank environment variable webhook header", func(t *testing.T) {
		assertInvalidWebhookHeader(t, "env:WARDEN_TEST_BLANK")
	})

	t.Run("rejects blank environment variable zone ID", func(t *testing.T) {
		assertInvalidZoneID(t, "env:WARDEN_TEST_BLANK")
	})

	t.Run("rejects missing environment variable API token", func(t *testing.T) {
		assertInvalidAPIToken(t, "env:WARDEN_TEST_MISSING_193")
	})

	t.Run("rejects missing environment variable webhook URL", func(t *testing.T) {
		assertInvalidWebhookURL(t, "env:WARDEN_TEST_MISSING_193")
	})

	t.Run("rejects missing environment variable webhook header", func(t *testing.T) {
		assertInvalidWebhookHeader(t, "env:WARDEN_TEST_MISSING_193")
	})

	t.Run("rejects missing environment variable zone ID", func(t *testing.T) {
		assertInvalidZoneID(t, "env:WARDEN_TEST_MISSING_193")
	})

	t.Run("rejects unknown reference scheme API token", func(t *testing.T) {
		assertInvalidAPIToken(t, "evn:WARDEN_TEST_EMPTY")
	})

	t.Run("rejects unknown reference scheme webhook URL", func(t *testing.T) {
		assertInvalidWebhookURL(t, "evn:WARDEN_TEST_EMPTY")
	})

	t.Run("rejects unknown reference scheme webhook header", func(t *testing.T) {
		assertInvalidWebhookHeader(t, "evn:WARDEN_TEST_EMPTY")
	})

	t.Run("rejects unknown reference scheme zone ID", func(t *testing.T) {
		assertInvalidZoneID(t, "evn:WARDEN_TEST_EMPTY")
	})
}

// assertInvalidAPIToken checks resolver failures for Cloudflare API credentials.
func assertInvalidAPIToken(t *testing.T, reference string) {
	t.Helper()

	_, _, err := buildEnforcement(config.Destinations{Cloudflare: map[string]cloudflare.Config{
		"edge": {ZoneID: strings.Repeat("a", 32), APIToken: reference},
	}})

	require.ErrorContains(t, err, `target "cloudflare.edge": api-token:`)
}

// assertInvalidWebhookURL checks resolver failures for webhook endpoints.
func assertInvalidWebhookURL(t *testing.T, reference string) {
	t.Helper()

	_, _, err := buildEnforcement(config.Destinations{
		Webhook: map[string]webhook.Config{
			"receiver": {
				Role: "enforcement",
				URL:  reference,
			},
		},
	})

	require.ErrorContains(t, err, `target "webhook.receiver": url:`)
}

// assertInvalidWebhookHeader checks resolver failures for outgoing header values.
func assertInvalidWebhookHeader(t *testing.T, reference string) {
	t.Helper()

	_, _, err := buildEnforcement(config.Destinations{
		Webhook: map[string]webhook.Config{
			"receiver": {Role: "enforcement", URL: "https://example.org/events", Headers: map[string]string{"X-API-Key": reference}},
		},
	})

	require.ErrorContains(t, err, `headers X-API-Key:`)
}

// assertInvalidZoneID checks resolver failures for Cloudflare zone identifiers.
func assertInvalidZoneID(t *testing.T, reference string) {
	t.Helper()

	_, _, err := buildEnforcement(config.Destinations{Cloudflare: map[string]cloudflare.Config{
		"edge": {ZoneID: reference, APIToken: "literal:valid:token"},
	}})

	require.ErrorContains(t, err, `target "cloudflare.edge": zone-id:`)
}

func TestDestinationsProviderValidation(t *testing.T) {
	t.Parallel()

	t.Run("invalid Cloudflare zone ID is reported before token lookup", func(t *testing.T) {
		t.Parallel()

		_, _, err := buildEnforcement(config.Destinations{Cloudflare: map[string]cloudflare.Config{
			"edge": {ZoneID: "invalid", APIToken: "env:WARDEN_TEST_UNDEFINED_TOKEN"},
		}})

		require.ErrorContains(t, err, "zone-id: expected a 32-character hexadecimal")
	})

	t.Run("webhook URL must use an allowed transport", func(t *testing.T) {
		t.Parallel()

		_, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"receiver": {
					Role: "enforcement",
					URL:  "http://remote.example/events",
				},
			},
		})

		require.ErrorContains(t, err, "url: expected HTTPS")
	})
}

func TestWebhookHeaderValueValidation(t *testing.T) {
	t.Run("rejects CRLF header injection", func(t *testing.T) {
		t.Parallel()

		assertInvalidHeaderValue(t, "evil\r\nX-Test: yes")
	})

	t.Run("rejects NUL header byte", func(t *testing.T) {
		t.Parallel()

		assertInvalidHeaderValue(t, "\x00bad")
	})

	t.Run("rejects DEL header byte", func(t *testing.T) {
		t.Parallel()

		assertInvalidHeaderValue(t, "bad\x7f")
	})

	t.Run("allows transport-related headers other than Content-Type", func(t *testing.T) {
		t.Parallel()

		providers, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"edge": {Role: "enforcement", URL: "https://example.org", Headers: map[string]string{
					"Host": "example.org", "Content-Length": "123", "Transfer-Encoding": "chunked",
				}},
			},
		})
		require.NoError(t, err)

		p := providers["edge"].Provider.(webhook.Provider[model.Decision])

		assert.Equal(t, "example.org", p.Target.Headers["Host"])
		assert.Equal(t, "123", p.Target.Headers["Content-Length"])
		assert.Equal(t, "chunked", p.Target.Headers["Transfer-Encoding"])
	})

	t.Run("accepts tabs in resolved header values", func(t *testing.T) {
		t.Parallel()

		_, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"edge": {
					Role:    "enforcement",
					URL:     "https://example.org",
					Headers: map[string]string{"X-Key": "abc\tdef"},
				},
			},
		})
		require.NoError(t, err)
	})

	t.Run("validates resolved header value", func(t *testing.T) {
		t.Setenv("WARDEN_TEST_BAD_HEADER_VALUE", "oops\r\nInjected: yes")
		_, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"edge": {
					Role:    "enforcement",
					URL:     "https://example.org",
					Headers: map[string]string{"X-Key": "env:WARDEN_TEST_BAD_HEADER_VALUE"},
				},
			},
		})

		require.ErrorContains(t, err, "invalid HTTP header value")
	})

	t.Run("direct initialization rejects malformed struct configuration", func(t *testing.T) {
		t.Parallel()

		_, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"edge": {
					Role:    "enforcement",
					URL:     "https://example.org",
					Headers: map[string]string{"Content-Type": "text/plain"},
				},
			},
		})

		require.ErrorContains(t, err, "Content-Type is reserved")
	})
}

// assertInvalidHeaderValue checks that invalid outbound HTTP header bytes are rejected.
func assertInvalidHeaderValue(t *testing.T, value string) {
	t.Helper()

	_, _, err := buildEnforcement(config.Destinations{
		Webhook: map[string]webhook.Config{
			"edge": {
				Role:    "enforcement",
				URL:     "https://example.org",
				Headers: map[string]string{"X-API-Key": value},
			},
		},
	})

	require.ErrorContains(t, err, "invalid HTTP header value")
}

func TestDeterministicDestinations(t *testing.T) {
	t.Parallel()

	t.Run("accepts an empty target configuration", func(t *testing.T) {
		t.Parallel()

		_, _, err := buildEnforcement(config.Destinations{})
		require.NoError(t, err)
	})

	t.Run("reports the alphabetically first invalid destination", func(t *testing.T) {
		t.Parallel()

		targets := config.Destinations{
			Webhook: map[string]webhook.Config{
				"zeta": {
					Role: "enforcement",
					URL:  "bad://example.org",
				},
				"alpha": {
					Role:    "enforcement",
					URL:     "https://example.org",
					Headers: map[string]string{"X-Key": "env:WARDEN_TEST_UNKNOWN_ALPHA_201"},
				},
			},
		}
		_, _, err := buildEnforcement(targets)

		require.ErrorContains(t, err, `target "webhook.alpha"`)
	})

	t.Run("reports the alphabetically first invalid header", func(t *testing.T) {
		t.Parallel()

		targets := config.Destinations{
			Webhook: map[string]webhook.Config{
				"ops": {
					Role: "enforcement",
					URL:  "https://example.org",
					Headers: map[string]string{
						"Z-Key": "env:WARDEN_TEST_UNKNOWN_Z_202",
						"A-Key": "env:WARDEN_TEST_UNKNOWN_A_203",
					},
				},
			},
		}
		_, _, err := buildEnforcement(targets)

		require.ErrorContains(t, err, "headers A-Key:")
	})
}

func TestWebhookBodyTemplate(t *testing.T) {
	t.Parallel()

	t.Run("uses a file reference", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "slack.json.tmpl")
		require.NoError(t, os.WriteFile(path, []byte(`{"text": {{ json .Payload.IP }}}`), 0o600))

		providers, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"slack": {
					Role:         "enforcement",
					URL:          "https://example.org/webhook",
					BodyTemplate: "file:" + path,
				},
			},
		})
		require.NoError(t, err)

		provider, ok := providers["slack"].Provider.(webhook.Provider[model.Decision])
		require.True(t, ok)
		require.NotNil(t, provider.Template)

		body, err := provider.Template.Render(map[string]any{"Payload": model.Decision{IP: "203.0.113.42"}})
		require.NoError(t, err)
		assert.JSONEq(t, `{"text":"203.0.113.42"}`, string(body))

		// Templates are compiled at startup, not re-read on delivery.
		require.NoError(t, os.WriteFile(path, []byte(`{"text":"changed"}`), 0o600))

		body, err = provider.Template.Render(map[string]any{"Payload": model.Decision{IP: "203.0.113.42"}})
		require.NoError(t, err)
		assert.JSONEq(t, `{"text":"203.0.113.42"}`, string(body))
	})

	t.Run("accepts an explicit literal template", func(t *testing.T) {
		t.Parallel()

		providers, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"slack": {
					Role:         "enforcement",
					URL:          "https://example.org/webhook",
					BodyTemplate: `literal:{"text": {{ json .Payload.IP }}}`,
				},
			},
		})
		require.NoError(t, err)

		provider := providers["slack"].Provider.(webhook.Provider[model.Decision])
		require.NotNil(t, provider.Template)

		body, err := provider.Template.Render(map[string]any{"Payload": model.Decision{IP: "203.0.113.42"}})
		require.NoError(t, err)
		assert.JSONEq(t, `{"text":"203.0.113.42"}`, string(body))
	})

	t.Run("does not require a template", func(t *testing.T) {
		t.Parallel()

		providers, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"plain": {
					Role: "enforcement",
					URL:  "https://example.org/webhook",
				},
			},
		})
		require.NoError(t, err)
		assert.Nil(t, providers["plain"].Provider.(webhook.Provider[model.Decision]).Template)
	})

	t.Run("rejects an unreadable template file", func(t *testing.T) {
		t.Parallel()

		_, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"slack": {
					Role:         "enforcement",
					URL:          "https://example.org/webhook",
					BodyTemplate: "file:" + filepath.Join(t.TempDir(), "missing.tmpl"),
				},
			},
		})

		require.ErrorContains(t, err, "body-template")
		assert.ErrorContains(t, err, `webhook.slack`)
	})

	t.Run("rejects a malformed template", func(t *testing.T) {
		t.Parallel()

		_, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"slack": {
					Role:         "enforcement",
					URL:          "https://example.org/webhook",
					BodyTemplate: `literal:{{ if .Payload.IP }}`,
				},
			},
		})

		require.ErrorContains(t, err, "body-template")
	})

	t.Run("rejects invalid rendered JSON at startup", func(t *testing.T) {
		t.Parallel()

		_, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"slack": {
					Role:         "enforcement",
					URL:          "https://example.org/webhook",
					BodyTemplate: `literal:{"text":`,
				},
			},
		})

		require.ErrorContains(t, err, "body-template")
		assert.ErrorContains(t, err, "not valid JSON")
	})

	t.Run("rejects blank optional template source", func(t *testing.T) {
		t.Parallel()

		_, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"slack": {
					Role:         "enforcement",
					URL:          "https://example.org/webhook",
					BodyTemplate: "   ",
				},
			},
		})

		require.ErrorContains(t, err, "body-template")
	})
}

func TestDestinationsResponse(t *testing.T) {
	t.Parallel()

	t.Run("does not configure response matching by default", func(t *testing.T) {
		t.Parallel()

		providers, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"ops": {
					Role: "enforcement",
					URL:  "https://example.org/notifications",
				},
			},
		})
		require.NoError(t, err)

		provider := providers["ops"].Provider.(webhook.Provider[model.Decision])

		assert.Nil(t, provider.Target.ResponseRule)
		assert.True(t, provider.Target.DiscardResponseBody)
		assert.True(t, provider.Target.ValidateJSON)
		assert.Equal(t, 64<<10, provider.Target.RequestBodyLimit)
		assert.Equal(t, 64<<10, provider.Target.ResponseBodyLimit)
		assert.Equal(t, defaultClientTimeout, provider.Target.Client.Timeout)
	})

	t.Run("constructs the Notifykit rule from YAML", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "warden.yaml")
		body := `
rules:
  brute-force:
    selector:
      kind: user
      events: [LOGIN_ERROR]
    aggregation:
      group-by: ip
      threshold: 2
      window: 1m
    actions:
      ban:
        duration: 15m
        destinations: [ops]
destinations:
  webhook:
    slack-bot:
      role: enforcement
      url: https://slack.com/api/chat.postMessage
      response:
        status-codes: "200-202"
        json:
          pointer: /ok
          equals: true
          error-pointer: /error
`
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))

		cfg, err := config.Load(path)
		require.NoError(t, err)

		providers, _, err := buildEnforcement(cfg.Destinations)
		require.NoError(t, err)

		provider := providers["slack-bot"].Provider.(webhook.Provider[model.Decision])
		require.NotNil(t, provider.Target.ResponseRule)
		assert.Equal(t, []int{200, 201, 202}, provider.Target.ResponseRule.StatusCodes)
		assert.NoError(t, provider.Target.ResponseRule.Evaluate(200, []byte(`{"ok":true}`)))
		assert.ErrorContains(t, provider.Target.ResponseRule.Evaluate(200, []byte(`{"ok":false,"error":"channel_not_found"}`)), "channel_not_found")
	})
}

func TestWebhookTemplateVars(t *testing.T) {
	t.Run("renders a template variable resolved at startup", func(t *testing.T) {
		const channel = "test-\"channel\""
		t.Setenv("WARDEN_TEST_CHANNEL", channel)

		path := filepath.Join(t.TempDir(), "webhook.json.tmpl")
		require.NoError(t, os.WriteFile(path, []byte(`{"channel":{{ .Vars.channel | json }}}`), 0o600))

		received := make(chan string, 1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var payload map[string]any

			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			value, _ := payload["channel"].(string)
			received <- value
		}))
		defer server.Close()

		providers, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"slack": {Role: "enforcement", URL: server.URL, BodyTemplate: "file:" + path, TemplateVars: map[string]string{"channel": "env:WARDEN_TEST_CHANNEL"}},
			},
		})
		require.NoError(t, err)

		t.Setenv("WARDEN_TEST_CHANNEL", "changed")
		require.NoError(t, providers["slack"].Provider.Deliver(t.Context(), model.Decision{
			State: model.DecisionBanned,
			IP:    "192.0.2.1",
		}))
		assert.Equal(t, channel, <-received)
	})

	t.Run("rejects a missing environment reference", func(t *testing.T) {
		t.Parallel()

		_, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"slack": {Role: "enforcement", URL: "https://example.org", BodyTemplate: `literal:{"channel":{{ .Vars.channel | json }}}`, TemplateVars: map[string]string{"channel": "env:WARDEN_TEST_MISSING_SLACK_CHANNEL_42"}},
			},
		})

		require.ErrorContains(t, err, `template-vars "channel"`)
	})

	t.Run("rejects an undeclared template variable", func(t *testing.T) {
		t.Parallel()

		_, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"slack": {Role: "enforcement", URL: "https://example.org", BodyTemplate: `literal:{"channel":{{ .Vars.channel | json }}}`},
			},
		})

		require.ErrorContains(t, err, "channel")
	})
}

// TestDestinationAttemptLimits verifies that bootstrap resolves limits into runtime targets.
func TestDestinationAttemptLimits(t *testing.T) {
	t.Parallel()

	t.Run("defaults both providers to three attempts", func(t *testing.T) {
		t.Parallel()

		destinations, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"receiver": {
					Role: "enforcement",
					URL:  "https://example.org/events",
				},
			},
			Cloudflare: map[string]cloudflare.Config{
				"edge": {ZoneID: strings.Repeat("a", 32), APIToken: "token"},
			},
		})

		require.NoError(t, err)
		assert.Equal(t, 3, destinations["receiver"].MaxAttempts)
		assert.Equal(t, 3, destinations["edge"].MaxAttempts)
	})

	t.Run("inherits global limit and applies per-target overrides", func(t *testing.T) {
		t.Parallel()

		global := 4
		slack := 2
		edge := 1
		destinations, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{
				"receiver": {
					Role: "enforcement",
					URL:  "https://example.org/events",
				},
				"slack": {
					Role:        "enforcement",
					URL:         "https://example.org/slack",
					MaxAttempts: &slack,
				},
			},
			Cloudflare: map[string]cloudflare.Config{
				"edge": {
					ZoneID:      strings.Repeat("a", 32),
					APIToken:    "token",
					MaxAttempts: &edge,
				},
			},
		}, config.Delivery{MaxAttempts: &global})

		require.NoError(t, err)
		assert.Equal(t, 4, destinations["receiver"].MaxAttempts)
		assert.Equal(t, 2, destinations["slack"].MaxAttempts)
		assert.Equal(t, 1, destinations["edge"].MaxAttempts)
	})
}

// buildEnforcement constructs the explicitly configured enforcement definitions for tests.
func buildEnforcement(cfg config.Destinations, policies ...config.Delivery) (map[string]enforcement.Target, []string, error) {
	catalog, err := cfg.Catalog()
	if err != nil {
		return nil, nil, err
	}

	var delivery config.Delivery
	if len(policies) > 0 {
		delivery = policies[0]
	}

	targets, err := BuildDestinations(catalog, delivery, false, "test")
	if err != nil {
		return nil, nil, err
	}

	return targets.Enforcement, catalog.NamesFor(destinations.Enforcement), nil
}

func TestBuildDestinations(t *testing.T) {
	t.Parallel()

	t.Run("constructs mixed roles with independent attempt limits", func(t *testing.T) {
		t.Parallel()

		limit := 2
		cfg := config.Destinations{
			Cloudflare: map[string]cloudflare.Config{
				"edge": {
					ZoneID:   strings.Repeat("a", 32),
					APIToken: "token",
				},
			},
			Webhook: map[string]webhook.Config{
				"firewall": {
					Role: "enforcement",
					URL:  "https://example.org/firewall",
				},
				"ops": {
					URL:         "https://example.org/notifications",
					MaxAttempts: &limit,
				},
			},
		}
		catalog, err := cfg.Catalog()
		require.NoError(t, err)

		global := 4
		targets, err := BuildDestinations(catalog, config.Delivery{MaxAttempts: &global}, false, "v1.2.3")
		require.NoError(t, err)

		assert.Len(t, targets.Enforcement, 2)
		assert.Len(t, targets.Notifications, 1)
		assert.Equal(t, "warden/1.2.3", targets.Enforcement["edge"].Provider.(cloudflare.Provider).UserAgent)
		assert.Equal(t, "warden/1.2.3", targets.Enforcement["firewall"].Provider.(webhook.Provider[model.Decision]).Target.Headers["User-Agent"])
		assert.Equal(t, "warden/1.2.3", targets.Notifications["ops"].Provider.(webhook.Provider[model.Notification]).Target.Headers["User-Agent"])
		assert.IsType(t, cloudflare.Provider{}, targets.Enforcement["edge"].Provider)
		assert.IsType(t, webhook.Provider[model.Decision]{}, targets.Enforcement["firewall"].Provider)
		assert.IsType(t, webhook.Provider[model.Notification]{}, targets.Notifications["ops"].Provider)
		assert.Equal(t, 4, targets.Enforcement["edge"].MaxAttempts)
		assert.Equal(t, 4, targets.Enforcement["firewall"].MaxAttempts)
		assert.Equal(t, 2, targets.Notifications["ops"].MaxAttempts)
		assert.Equal(t, "9c53f3aba035217710089c7bc5a9b139149e8da46815c96c5142c319c13ce6e0", targets.Enforcement["edge"].Identity)
		assert.Equal(t, "9ebfc134e395f60c0dd68964ce341dc1363791dada174b33343165f3a36eb971", targets.Notifications["ops"].Identity)
	})

	t.Run("skips only enforcement resolution in observe-only mode", func(t *testing.T) {
		t.Parallel()

		cfg := config.Destinations{
			Cloudflare: map[string]cloudflare.Config{
				"edge": {
					ZoneID:   "file:" + t.TempDir() + "/missing-zone",
					APIToken: "file:" + t.TempDir() + "/missing-token",
				},
			},
			Webhook: map[string]webhook.Config{
				"firewall": {
					Role: "enforcement",
					URL:  "file:" + t.TempDir() + "/missing-url",
				},
				"ops": {URL: "https://example.org/notifications"},
			},
		}
		catalog, err := cfg.Catalog()
		require.NoError(t, err)

		targets, err := BuildDestinations(catalog, config.Delivery{}, true, "test")
		require.NoError(t, err)

		assert.Empty(t, targets.Enforcement)
		assert.Contains(t, targets.Notifications, "ops")
		assert.Equal(t, []string{"edge", "firewall"}, catalog.NamesFor(destinations.Enforcement))

		_, err = BuildDestinations(catalog, config.Delivery{}, false, "test")
		require.ErrorContains(t, err, "zone-id")
	})

	t.Run("rejects unresolved notification credentials in observe-only mode", func(t *testing.T) {
		t.Parallel()

		cfg := config.Destinations{
			Webhook: map[string]webhook.Config{
				"ops": {URL: "file:" + t.TempDir() + "/missing-url"},
			},
		}
		catalog, err := cfg.Catalog()
		require.NoError(t, err)

		_, err = BuildDestinations(catalog, config.Delivery{}, true, "test")
		require.ErrorContains(t, err, `target "webhook.ops": url:`)
	})

	t.Run("rejects duplicate exclusive Cloudflare zones after normalization", func(t *testing.T) {
		t.Parallel()

		cfg := config.Destinations{
			Cloudflare: map[string]cloudflare.Config{
				"primary": {
					ZoneID:   strings.Repeat("a", 32),
					APIToken: "first-token",
				},
				"secondary": {
					ZoneID:   strings.Repeat("A", 32),
					APIToken: "second-token",
				},
			},
		}
		catalog, err := cfg.Catalog()
		require.NoError(t, err)

		_, err = BuildDestinations(catalog, config.Delivery{}, false, "test")
		require.ErrorContains(t, err, `destinations "primary" and "secondary" reference the same exclusive cloudflare resource`)
	})

	t.Run("permits shared notification endpoints", func(t *testing.T) {
		t.Parallel()

		cfg := config.Destinations{
			Webhook: map[string]webhook.Config{
				"first":  {URL: "https://example.org/hook"},
				"second": {URL: "https://example.org/hook"},
			},
		}
		catalog, err := cfg.Catalog()
		require.NoError(t, err)

		targets, err := BuildDestinations(catalog, config.Delivery{}, false, "test")
		require.NoError(t, err)

		assert.Len(t, targets.Notifications, 2)
		assert.Equal(t, targets.Notifications["first"].Identity, targets.Notifications["second"].Identity)
	})
}

func TestProviderUserAgent(t *testing.T) {
	t.Parallel()
	t.Run("release version", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "warden/1.2.3", providerUserAgent("v1.2.3"))
	})
	t.Run("development build", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "warden/dev", providerUserAgent("dev"))
	})
	t.Run("missing build metadata", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, "warden/dev", providerUserAgent(""))
	})
}
