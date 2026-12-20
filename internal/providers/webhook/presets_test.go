package webhook

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gi8lino/keycloak-warden/internal/destinations"
)

func TestPresetDefaults(t *testing.T) {
	t.Parallel()

	t.Run("Slack API rejects unsuccessful acknowledgements", func(t *testing.T) {
		t.Parallel()
		cfg, err := (Config{Preset: "builtin:slack-bot"}).withPreset()
		require.NoError(t, err)
		assert.Equal(t, "https://slack.com/api/chat.postMessage", cfg.URL)
		require.NotNil(t, cfg.Response)
		rule, err := cfg.Response.Rule()
		require.NoError(t, err)
		require.NotNil(t, rule.JSON)
		assert.Equal(t, "/ok", rule.JSON.Pointer)
		assert.JSONEq(t, "true", string(rule.JSON.Equals))
		assert.Equal(t, "/error", rule.JSON.ErrorPointer)
	})

	t.Run("explicit values take precedence", func(t *testing.T) {
		t.Parallel()
		original := Config{
			Preset:       "builtin:slack-bot",
			URL:          "https://example.org/relay",
			BodyTemplate: "file:/custom.tmpl",
			Response:     &ResponseConfig{StatusCodes: "202"},
		}
		got, err := original.withPreset()
		require.NoError(t, err)
		assert.Equal(t, original, got)
	})

	t.Run("rejects unknown names", func(t *testing.T) {
		t.Parallel()
		require.ErrorContains(t, Config{Preset: "builtin:unknown"}.Validate(), "unknown webhook preset")
	})

	t.Run("rejects enforcement presets", func(t *testing.T) {
		t.Parallel()
		cfg := Config{Role: destinations.Enforcement, Preset: "builtin:msteams"}
		require.ErrorContains(t, cfg.Validate(), "notification role")
	})

	t.Run("incoming webhooks require a URL", func(t *testing.T) {
		t.Parallel()
		require.ErrorContains(t, Config{Preset: "builtin:slack-webhook"}.Validate(), "url")
	})
}
