package config

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gi8lino/keycloak-warden/internal/application/detection"
	"github.com/gi8lino/keycloak-warden/internal/application/events"
	"github.com/gi8lino/keycloak-warden/internal/providers/cloudflare"
	"github.com/gi8lino/keycloak-warden/internal/providers/webhook"
)

func TestConfigValidate(t *testing.T) {
	t.Parallel()

	t.Run("accepts a valid detection rule and destination", func(t *testing.T) {
		t.Parallel()

		cfg := Config{
			Rules: detection.Rules{"brute-force": {
				Selector: detection.Selector{
					Kind:   events.KindUser,
					Events: []string{events.TypeLoginError},
				},
				Aggregation: detection.Aggregation{
					GroupBy:   detection.GroupIP,
					Threshold: 5,
					Window:    time.Minute,
				},
				Actions: detection.Actions{
					Ban: detection.BanAction{
						Duration:     15 * time.Minute,
						Destinations: []string{"ops"},
					},
				},
			}},
			Destinations: Destinations{
				Webhook: map[string]webhook.Config{"ops": {URL: "https://example.org", Role: "enforcement"}},
			},
		}
		require.NoError(t, cfg.Validate())
	})

	t.Run("rejects a missing detection threshold", func(t *testing.T) {
		t.Parallel()

		cfg := Config{Rules: detection.Rules{"brute-force": {
			Selector: detection.Selector{
				Kind:   events.KindUser,
				Events: []string{events.TypeLoginError},
			},
			Aggregation: detection.Aggregation{
				GroupBy: detection.GroupIP,
				Window:  time.Minute,
			},
			Actions: detection.Actions{
				Ban: detection.BanAction{
					Duration:     15 * time.Minute,
					Destinations: []string{"ops"},
				},
			},
		}}}

		require.ErrorContains(t, cfg.Validate(), "threshold")
	})

	t.Run("rejects invalid target headers before initialization", func(t *testing.T) {
		t.Parallel()

		cfg := Config{
			Rules: detection.Rules{"brute-force": {
				Selector: detection.Selector{
					Kind:   events.KindUser,
					Events: []string{events.TypeLoginError},
				},
				Aggregation: detection.Aggregation{
					GroupBy:   detection.GroupIP,
					Threshold: 5,
					Window:    time.Minute,
				},
				Actions: detection.Actions{
					Ban: detection.BanAction{
						Duration:     15 * time.Minute,
						Destinations: []string{"ops"},
					},
				},
			}},
			Destinations: Destinations{
				Webhook: map[string]webhook.Config{
					"ops": {URL: "https://example.org", Headers: map[string]string{"Content-Type": "text/plain"}},
				},
			},
		}

		require.ErrorContains(t, cfg.Validate(), "Content-Type is reserved")
	})

	t.Run("accepts monitoring rules without destinations", func(t *testing.T) {
		t.Parallel()

		cfg := Config{Rules: detection.Rules{"brute-force": {
			Selector: detection.Selector{
				Kind:   events.KindUser,
				Events: []string{events.TypeLoginError},
			},
			Aggregation: detection.Aggregation{
				GroupBy:   detection.GroupIP,
				Threshold: 5,
				Window:    time.Minute,
			},
		}}}
		require.NoError(t, cfg.Validate())
	})
}

func TestTargetsValidate(t *testing.T) {
	t.Parallel()

	t.Run("accepts an empty destination configuration", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, validateCatalog(Destinations{}))
	})

	t.Run("rejects an invalid attempt limit without destinations", func(t *testing.T) {
		t.Parallel()

		limit := 0
		delivery := Delivery{MaxAttempts: &limit}

		require.ErrorContains(t, delivery.Validate(), "max-attempts")
	})

	t.Run("allows arbitrary valid HTTP headers except Content-Type", func(t *testing.T) {
		t.Parallel()

		targets := Destinations{
			Webhook: map[string]webhook.Config{
				"ops": {URL: "env:WEBHOOK_URL", Headers: map[string]string{
					"Authorization":       "env:WEBHOOK_AUTH",
					"Host":                "example.org",
					"Content-Length":      "42",
					"Transfer-Encoding":   "chunked",
					"Proxy-Authorization": "token",
					"X-API_Key":           "literal:custom:value",
				}},
			},
		}
		require.NoError(t, validateCatalog(targets))
	})

	rejectHeaderName := func(t *testing.T, name string) {
		t.Helper()

		targets := Destinations{
			Webhook: map[string]webhook.Config{
				"ops": {URL: "https://example.org", Headers: map[string]string{name: "value"}},
			},
		}

		require.ErrorContains(t, validateCatalog(targets), "headers")
	}

	t.Run("rejects empty header name", func(t *testing.T) {
		t.Parallel()

		rejectHeaderName(t, "")
	})

	t.Run("rejects header name containing spaces", func(t *testing.T) {
		t.Parallel()

		rejectHeaderName(t, "X Bad")
	})

	t.Run("rejects header name containing a colon", func(t *testing.T) {
		t.Parallel()

		rejectHeaderName(t, "X:Bad")
	})

	t.Run("rejects header name containing a newline", func(t *testing.T) {
		t.Parallel()

		rejectHeaderName(t, "X\nBad")
	})

	t.Run("rejects non ASCII header name", func(t *testing.T) {
		t.Parallel()

		rejectHeaderName(t, "X-Ä")
	})

	t.Run("rejects reserved Content-Type header", func(t *testing.T) {
		t.Parallel()

		rejectHeaderName(t, "Content-Type")
	})

	t.Run("rejects lowercase content-type header", func(t *testing.T) {
		t.Parallel()

		rejectHeaderName(t, "content-type")
	})

	t.Run("rejects uppercase CONTENT-TYPE header", func(t *testing.T) {
		t.Parallel()

		rejectHeaderName(t, "CONTENT-TYPE")
	})

	t.Run("reserves Content-Type explicitly", func(t *testing.T) {
		t.Parallel()

		targets := Destinations{
			Webhook: map[string]webhook.Config{
				"ops": {URL: "https://example.org", Headers: map[string]string{"cOnTeNt-TyPe": "text/plain"}},
			},
		}

		require.ErrorContains(t, validateCatalog(targets), "Content-Type is reserved")
	})

	t.Run("rejects duplicate header names case-insensitively", func(t *testing.T) {
		t.Parallel()

		targets := Destinations{
			Webhook: map[string]webhook.Config{
				"ops": {URL: "https://example.org", Headers: map[string]string{"x-api-key": "a", "X-API-Key": "b"}},
			},
		}

		require.ErrorContains(t, validateCatalog(targets), "duplicate header name")
	})

	rejectWebhookName := func(t *testing.T, name string) {
		t.Helper()

		targets := Destinations{
			Webhook: map[string]webhook.Config{name: {URL: "https://example.org"}},
		}

		require.ErrorContains(t, validateCatalog(targets), "name")
	}

	t.Run("rejects empty webhook target name", func(t *testing.T) {
		t.Parallel()

		rejectWebhookName(t, "")
	})

	t.Run("rejects whitespace-only webhook target name", func(t *testing.T) {
		t.Parallel()

		rejectWebhookName(t, " ")
	})

	t.Run("rejects webhook target name containing spaces", func(t *testing.T) {
		t.Parallel()

		rejectWebhookName(t, "bad name")
	})

	t.Run("rejects webhook target name containing a newline", func(t *testing.T) {
		t.Parallel()

		rejectWebhookName(t, "bad\nname")
	})

	t.Run("rejects invalid Cloudflare target name", func(t *testing.T) {
		t.Parallel()

		targets := Destinations{Cloudflare: map[string]cloudflare.Config{
			"bad name": {ZoneID: strings.Repeat("a", 32), APIToken: "token"},
		}}

		require.ErrorContains(t, validateCatalog(targets), "name")
	})

	t.Run("accepts slashes in webhook target names", func(t *testing.T) {
		t.Parallel()

		targets := Destinations{
			Webhook: map[string]webhook.Config{"ops/alerts": {URL: "https://example.org"}},
		}
		require.NoError(t, validateCatalog(targets))
	})

	t.Run("accepts slashes in Cloudflare target names", func(t *testing.T) {
		t.Parallel()

		targets := Destinations{Cloudflare: map[string]cloudflare.Config{
			"primary/zone": {ZoneID: strings.Repeat("a", 32), APIToken: "token"},
		}}
		require.NoError(t, validateCatalog(targets))
	})

	t.Run("rejects empty webhook URL", func(t *testing.T) {
		t.Parallel()

		targets := Destinations{
			Webhook: map[string]webhook.Config{"ops": {}},
		}

		assert.ErrorContains(t, validateCatalog(targets), "url")
	})

	t.Run("rejects empty header reference", func(t *testing.T) {
		t.Parallel()

		targets := Destinations{
			Webhook: map[string]webhook.Config{
				"ops": {URL: "https://example.org", Headers: map[string]string{"X-Key": " "}},
			},
		}

		assert.ErrorContains(t, validateCatalog(targets), "headers")
	})

	t.Run("rejects empty Cloudflare zone", func(t *testing.T) {
		t.Parallel()

		targets := Destinations{Cloudflare: map[string]cloudflare.Config{"edge": {APIToken: "token"}}}

		assert.ErrorContains(t, validateCatalog(targets), "zone-id")
	})

	t.Run("rejects empty Cloudflare token", func(t *testing.T) {
		t.Parallel()

		targets := Destinations{Cloudflare: map[string]cloudflare.Config{"edge": {ZoneID: strings.Repeat("a", 32)}}}

		assert.ErrorContains(t, validateCatalog(targets), "api-token")
	})

	t.Run("returns deterministic first target error", func(t *testing.T) {
		t.Parallel()

		targets := Destinations{
			Webhook:    map[string]webhook.Config{"zeta": {}, "alpha": {}},
			Cloudflare: map[string]cloudflare.Config{"aaa": {}},
		}

		require.ErrorContains(t, validateCatalog(targets), `target "webhook.alpha": url:`)
	})

	t.Run("returns deterministic first header error", func(t *testing.T) {
		t.Parallel()

		targets := Destinations{
			Webhook: map[string]webhook.Config{
				"ops": {URL: "https://example.org", Headers: map[string]string{"Z-Bad": "", "A-Bad": ""}},
			},
		}

		require.ErrorContains(t, validateCatalog(targets), `headers A-Bad:`)
	})
}

// validateCatalog returns the structural validation result of typed destination definitions.
func validateCatalog(cfg Destinations) error {
	_, err := cfg.Catalog()
	return err
}
