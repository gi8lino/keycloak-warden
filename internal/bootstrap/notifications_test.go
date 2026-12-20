package bootstrap

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gi8lino/keycloak-warden/internal/application/notifications"
	"github.com/gi8lino/keycloak-warden/internal/config"
	"github.com/gi8lino/keycloak-warden/internal/providers/webhook"
	"github.com/gi8lino/keycloak-warden/pkg/model"
)

func TestNotifications(t *testing.T) {
	t.Parallel()

	t.Run("shares webhook settings and routing identity with enforcement", func(t *testing.T) {
		t.Parallel()

		settings := webhook.Config{
			URL:          "https://example.org/hook",
			Headers:      map[string]string{"X-Source": "warden"},
			BodyTemplate: `literal:{"id": {{ .Payload.ID | json }}, "channel": {{ .Vars.channel | json }}}`,
			TemplateVars: map[string]string{"channel": "example"},
		}
		notificationTargets, err := buildNotifications(config.Destinations{
			Webhook: map[string]webhook.Config{"ops": settings},
		})
		require.NoError(t, err)

		settings.Role = "enforcement"

		enforcementTargets, _, err := buildEnforcement(config.Destinations{
			Webhook: map[string]webhook.Config{"ops": settings},
		})
		require.NoError(t, err)

		notification := notificationTargets["ops"]
		enforcement := enforcementTargets["ops"]
		assert.IsType(t, webhook.Provider[model.Notification]{}, notification.Provider)
		assert.IsType(t, webhook.Provider[model.Decision]{}, enforcement.Provider)
		assert.Equal(t, enforcement.Identity, notification.Identity)
		assert.Equal(t, enforcement.MaxAttempts, notification.MaxAttempts)
	})

	t.Run("validates expiry templates for opted in destinations", func(t *testing.T) {
		t.Parallel()

		_, err := buildNotifications(config.Destinations{
			Webhook: map[string]webhook.Config{
				"ops": {
					URL:          "https://example.org/hook",
					SendResolved: true,
					BodyTemplate: `literal:{{ if eq .Payload.Kind "ban-expired" }}{{ .Payload.Manual.Decision.IP | json }}{{ else }}{}{{ end }}`,
				},
			},
		})
		require.ErrorContains(t, err, "body-template")
	})

	t.Run("rejects a decision-only template for an incident", func(t *testing.T) {
		t.Parallel()

		_, err := buildNotifications(config.Destinations{
			Webhook: map[string]webhook.Config{
				"ops": {
					URL:          "https://example.org/hook",
					BodyTemplate: `literal:{"state": {{ .Payload.State | json }}}`,
				},
			},
		})

		require.ErrorContains(t, err, "body-template")
	})
}

func TestBuiltinNotificationPresets(t *testing.T) {
	t.Parallel()

	t.Run("Slack incoming webhook", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, buildPreset(webhook.Config{Preset: "builtin:slack-webhook", URL: "https://example.org/hook"}))
	})

	t.Run("Slack bot defaults and case insensitive authorization", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, buildPreset(webhook.Config{
			Preset:       "builtin:slack-bot",
			Headers:      map[string]string{"authorization": "literal:Bearer test"},
			TemplateVars: map[string]string{"channel": "C123"},
		}))
	})

	t.Run("Teams Adaptive Card", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, buildPreset(webhook.Config{Preset: "builtin:msteams", URL: "https://example.org/hook"}))
	})

	t.Run("requires bot authorization", func(t *testing.T) {
		t.Parallel()
		err := buildPreset(webhook.Config{Preset: "builtin:slack-bot", TemplateVars: map[string]string{"channel": "C123"}})
		require.ErrorContains(t, err, "Authorization")
	})

	t.Run("requires a nonblank resolved channel", func(t *testing.T) {
		t.Parallel()
		err := buildPreset(webhook.Config{
			Preset:       "builtin:slack-bot",
			Headers:      map[string]string{"Authorization": "literal:Bearer test"},
			TemplateVars: map[string]string{"channel": "literal:   "},
		})
		require.ErrorContains(t, err, "channel")
	})
}

// buildPreset checks a preset against representative payloads, including expiry.
func buildPreset(target webhook.Config) error {
	target.SendResolved = true
	_, err := buildNotifications(config.Destinations{Webhook: map[string]webhook.Config{"example": target}})
	return err
}

// buildNotifications constructs configured notification definitions for tests.
func buildNotifications(cfg config.Destinations) (map[string]notifications.Target, error) {
	catalog, err := cfg.Catalog()
	if err != nil {
		return nil, err
	}

	targets, err := BuildDestinations(catalog, config.Delivery{}, false, "test")
	return targets.Notifications, err
}
