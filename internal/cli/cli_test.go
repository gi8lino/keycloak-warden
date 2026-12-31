package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gi8lino/keycloak-warden/internal/application/bans"
	"github.com/gi8lino/keycloak-warden/internal/command/output"
	"github.com/gi8lino/keycloak-warden/pkg/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"
)

// assertServeFailureLogs checks the complete structured startup failure stream.
func assertServeFailureLogs(t *testing.T, output io.Reader, event string, err error) {
	t.Helper()

	decoder := json.NewDecoder(output)
	var startup, overrides, failure map[string]any

	require.NoError(t, decoder.Decode(&startup))
	require.NoError(t, decoder.Decode(&overrides))
	require.NoError(t, decoder.Decode(&failure))
	require.ErrorIs(t, decoder.Decode(new(any)), io.EOF)

	assert.Equal(t, "INFO", startup["level"])
	assert.Equal(t, "app_starting", startup["event"])
	assert.Equal(t, "INFO", overrides["level"])
	assert.Equal(t, "cli_overrides", overrides["event"])
	assert.Equal(t, "ERROR", failure["level"])
	assert.Equal(t, event, failure["event"])
	assert.Equal(t, err.Error(), failure["error"])
}

func TestRun(t *testing.T) {
	t.Parallel()

	t.Run("missing command prints root help and returns error", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer

		err := Run(t.Context(), nil, "test", io.Discard, &stderr)

		require.ErrorContains(t, err, "requires a subcommand")
		assert.Contains(t, stderr.String(), "serve")
		assert.Contains(t, stderr.String(), "ban")
		assert.Contains(t, stderr.String(), "unban")
		assert.Contains(t, stderr.String(), "list-active")
		assert.Contains(t, stderr.String(), "inspect")
		assert.Contains(t, stderr.String(), "--listen-address")
		assert.Contains(t, stderr.String(), "--route-prefix")
	})

	t.Run("serve help contains operational flags", func(t *testing.T) {
		t.Parallel()

		var stdout bytes.Buffer

		require.NoError(t, Run(t.Context(), []string{"serve", "--help"}, "test", &stdout, io.Discard))
		assert.Contains(t, stdout.String(), "--snitch-secret")
		assert.Contains(t, stdout.String(), "--admin-token")
		help := strings.Join(strings.Fields(stdout.String()), " ")
		assert.Contains(t, help, "nonblank")
		assert.Contains(t, help, "empty disables routes")
		assert.Equal(t, 2, strings.Count(help, "openssl rand -hex 32"))
		assert.NotContains(t, stdout.String(), "--management-token")
		assert.Contains(t, stdout.String(), "--access-log")
		assert.Contains(t, stdout.String(), "--metrics")
		assert.Contains(t, stdout.String(), "--management-listen-address")
		assert.Contains(t, stdout.String(), "--database")
		assert.Contains(t, stdout.String(), "--config")
	})

	t.Run("serve rejects an invalid route prefix during parsing", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"serve",
			"--route-prefix", "/warden/../api",
		}, "test", io.Discard, &stderr)

		require.ErrorContains(t, err, "route prefix")
		assert.Contains(t, stderr.String(), "route-prefix")
	})

	t.Run("inspect help exposes remote administration flags", func(t *testing.T) {
		t.Parallel()

		var stdout bytes.Buffer

		require.NoError(t, Run(t.Context(), []string{"inspect", "--help"}, "test", &stdout, io.Discard))
		assert.Contains(t, stdout.String(), "--admin-token")
		assert.Contains(t, stdout.String(), "--application-url")
		assert.Contains(t, strings.Join(strings.Fields(stdout.String()), " "), "matching the running Warden server")
		assert.NotContains(t, stdout.String(), "--database")
		assert.NotContains(t, stdout.String(), "--config")
		assert.NotContains(t, stdout.String(), "--snitch-secret")
	})

	t.Run("list-active help exposes remote administration flags", func(t *testing.T) {
		t.Parallel()

		var stdout bytes.Buffer

		require.NoError(t, Run(t.Context(), []string{"list-active", "--help"}, "test", &stdout, io.Discard))
		assert.Contains(t, stdout.String(), "--admin-token")
		assert.Contains(t, stdout.String(), "--application-url")
		assert.NotContains(t, stdout.String(), "--database")
		assert.NotContains(t, stdout.String(), "--config")
	})

	t.Run("list-active rejects positional arguments", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer
		err := Run(t.Context(), []string{"list-active", "--admin-token=test-secret", "unexpected"}, "test", io.Discard, &stderr)

		require.ErrorContains(t, err, "accepts no positional arguments")
		assert.Contains(t, stderr.String(), "accepts no positional arguments")
	})

	t.Run("inspect rejects missing ID", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer
		err := Run(t.Context(), []string{"inspect"}, "test", io.Discard, &stderr)

		require.ErrorContains(t, err, "positional")
		assert.Contains(t, stderr.String(), "positional")
	})

	t.Run("serve requires readable config", func(t *testing.T) {
		t.Parallel()

		var stdout, stderr bytes.Buffer
		missing := filepath.Join(t.TempDir(), "missing.yaml")
		err := Run(t.Context(), []string{
			"serve",
			"--config", missing,
			"--snitch-secret", "test-secret",
			"--log-format=json",
		}, "test", &stdout, &stderr)

		require.ErrorContains(t, err, "missing.yaml")
		require.ErrorIs(t, err, os.ErrNotExist)
		assert.Empty(t, stderr.String())

		assertServeFailureLogs(t, &stdout, "config_load_failed", err)
	})

	t.Run("serve reports missing configuration using text format", func(t *testing.T) {
		t.Parallel()

		var stdout, stderr bytes.Buffer
		missing := filepath.Join(t.TempDir(), "missing.yaml")
		err := Run(t.Context(), []string{
			"serve",
			"--config", missing,
			"--snitch-secret", "test-secret",
			"--log-format=text",
		}, "test", &stdout, &stderr)

		require.ErrorIs(t, err, os.ErrNotExist)
		assert.Empty(t, stderr.String())
		assert.Contains(t, stdout.String(), "level=ERROR")
		assert.Contains(t, stdout.String(), "event=config_load_failed")
		assert.Contains(t, stdout.String(), "missing.yaml")
		assert.Equal(t, 3, strings.Count(stdout.String(), "\n"))
	})

	t.Run("serve reports invalid detection policy once", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "warden.yaml")
		require.NoError(t, os.WriteFile(path, []byte(`rules:
  builtin.brute-force:
    enabled: true
    actions:
      ban:
        destinations: [edge]
destinations:
  webhook:
    edge:
      role: enforcement
      url: http://127.0.0.1:8090/hook
`), 0o600))

		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"serve",
			"--config", path,
			"--snitch-secret", "test-secret",
			"--log-format=json",
		}, "test", &stdout, &stderr)

		require.ErrorContains(t, err, "ban destinations require a positive duration")
		assert.Empty(t, stderr.String())

		assertServeFailureLogs(t, &stdout, "server_run_failed", err)
	})

	t.Run("serve rejects operational settings in YAML", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "warden.yaml")

		require.NoError(t, os.WriteFile(
			path,
			[]byte("listen-address: 127.0.0.1:8081\nrules:\n  brute-force:\n    selector:\n      kind: user\n      events: [LOGIN_ERROR]\n    aggregation:\n      group-by: ip\n      threshold: 2\n      window: 1m\n"),
			0o600,
		))

		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"serve",
			"--config", path,
			"--snitch-secret", "test-secret",
			"--log-format=json",
		}, "test", &stdout, &stderr)

		require.ErrorContains(t, err, "invalid Warden YAML")
		assert.Empty(t, stderr.String())

		assertServeFailureLogs(t, &stdout, "config_load_failed", err)
	})

	t.Run("serve validates the secret", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "warden.yaml")

		require.NoError(t, os.WriteFile(path, []byte("rules:\n  brute-force:\n    selector:\n      kind: user\n      events: [LOGIN_ERROR]\n    aggregation:\n      group-by: ip\n      threshold: 2\n      window: 1m\n"), 0o600))

		var stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"serve",
			"--config", path,
			"--listen-address", "127.0.0.1:8081",
			"--database", "warden.db",
			"--snitch-secret", "",
		}, "test", io.Discard, &stderr)

		require.ErrorContains(t, err, "snitch-secret")
	})

	t.Run("ban flags stay command scoped", func(t *testing.T) {
		t.Parallel()

		var stdout bytes.Buffer

		require.NoError(t, Run(t.Context(), []string{"ban", "--help"}, "test", &stdout, io.Discard))
		assert.Contains(t, stdout.String(), "--admin-token")
		assert.Contains(t, stdout.String(), "--application-url")
		assert.NotContains(t, stdout.String(), "--management-url")
		assert.NotContains(t, stdout.String(), "--database")
		assert.NotContains(t, stdout.String(), "--config")
	})

	t.Run("unban flags stay command scoped", func(t *testing.T) {
		t.Parallel()

		var stdout bytes.Buffer

		require.NoError(t, Run(t.Context(), []string{"unban", "--help"}, "test", &stdout, io.Discard))
		assert.Contains(t, stdout.String(), "--admin-token")
		assert.Contains(t, stdout.String(), "--application-url")
		assert.NotContains(t, stdout.String(), "--management-url")
		assert.NotContains(t, stdout.String(), "--database")
		assert.NotContains(t, stdout.String(), "--config")
	})

	t.Run("ban rejects invalid application URL during flag parsing", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"ban", "203.0.113.1",
			"--duration", "1h",
			"--reason", "test",
			"--application-url", "http://warden:8081",
		}, "test", io.Discard, &stderr)

		require.ErrorContains(t, err, "HTTPS")
		assert.Contains(t, stderr.String(), "application-url")
	})

	t.Run("unban rejects invalid application URL during flag parsing", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"unban", "203.0.113.1",
			"--application-url", "http://warden:8081",
		}, "test", io.Discard, &stderr)

		require.ErrorContains(t, err, "HTTPS")
		assert.Contains(t, stderr.String(), "application-url")
	})

	t.Run("output flag supports json after ban command", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"decision":{"id":"018f1234-5678-7000-8000-000000000003","ipAddress":"203.0.113.10"},"sources":[],"deliveries":[]}`))
		}))
		defer server.Close()

		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"ban", "203.0.113.10",
			"--duration", "1h",
			"--reason", "Incident",
			"--application-url", server.URL,
			"--admin-token", "secret",
			"--output", "json",
		}, "test", &stdout, &stderr)

		require.NoError(t, err, stderr.String())

		var result struct {
			// Operation identifies the requested administrative action.
			Operation output.Operation `json:"operation"`
			// Results contains the outcome for each requested address.
			Results []struct {
				// IPAddress is the canonical address selected by the operation.
				IPAddress string `json:"ipAddress"`
				// Success reports whether this address operation succeeded.
				Success bool `json:"success"`
				// Ban is the resulting ban view returned by the operation.
				Ban struct {
					// Decision contains the effective desired state for the address.
					Decision struct {
						// ID identifies the event or decision in this response.
						ID string `json:"id"`
					} `json:"decision"`
				} `json:"ban"`
			} `json:"results"`
			// Succeeded counts successful address operations.
			Succeeded int `json:"succeeded"`
		}

		require.NoError(t, json.Unmarshal(stdout.Bytes(), &result))
		assert.Equal(t, output.OperationBan, result.Operation)
		assert.Equal(t, 1, result.Succeeded)
		require.Len(t, result.Results, 1)
		assert.Equal(t, "203.0.113.10", result.Results[0].IPAddress)
		assert.True(t, result.Results[0].Success)
		assert.Equal(t, "018f1234-5678-7000-8000-000000000003", result.Results[0].Ban.Decision.ID)
	})

	t.Run("output flag supports yaml before unban command", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(`{"items":[{"decision":{"id":"018f1234-5678-7000-8000-000000000003","ipAddress":"203.0.113.10"},"sources":[],"deliveries":[]}]}`))
				return
			}

			_, _ = w.Write([]byte(`{"decision":{"id":"018f1234-5678-7000-8000-000000000003","ipAddress":"203.0.113.10","state":"unbanned"},"sources":[],"deliveries":[]}`))
		}))
		defer server.Close()

		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"--output", "yaml",
			"unban", "203.0.113.10",
			"--application-url", server.URL,
			"--admin-token", "secret",
		}, "test", &stdout, &stderr)

		require.NoError(t, err, stderr.String())

		var result struct {
			// Operation identifies the requested administrative action.
			Operation output.Operation `yaml:"operation"`
			// Succeeded counts successful address operations.
			Succeeded int `yaml:"succeeded"`
			// Results contains the outcome for each requested address.
			Results []struct {
				// IPAddress is the canonical address selected by the operation.
				IPAddress string `yaml:"ipAddress"`
				// Success reports whether this address operation succeeded.
				Success bool `yaml:"success"`
			} `yaml:"results"`
		}

		require.NoError(t, yaml.Load(stdout.Bytes(), &result))
		assert.Equal(t, output.OperationUnban, result.Operation)
		assert.Equal(t, 1, result.Succeeded)
		require.Len(t, result.Results, 1)
		assert.Equal(t, "203.0.113.10", result.Results[0].IPAddress)
		assert.True(t, result.Results[0].Success)
	})

	t.Run("rejects unsupported output format during flag parsing", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"ban", "203.0.113.10",
			"--duration", "1h",
			"--reason", "Incident",
			"--output", "xml",
		}, "test", io.Discard, &stderr)

		require.Error(t, err)
		assert.Contains(t, stderr.String(), "xml")
	})

	t.Run("rejects text output during flag parsing", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"ban", "203.0.113.10",
			"--duration", "1h",
			"--reason", "Incident",
			"--output", "text",
		}, "test", io.Discard, &stderr)

		require.Error(t, err)
		assert.Contains(t, stderr.String(), "text")
	})

	t.Run("root output flag appears in help", func(t *testing.T) {
		t.Parallel()

		var stdout bytes.Buffer

		require.NoError(t, Run(t.Context(), []string{"--help"}, "test", &stdout, io.Discard))
		assert.Contains(t, stdout.String(), "--output")
	})

	t.Run("ban requires at least one positional IP", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"ban",
			"--duration", "1h",
			"--reason", "incident",
		}, "test", io.Discard, &stderr)

		require.Error(t, err)
		assert.NotEmpty(t, stderr.String())
	})

	t.Run("unban requires at least one positional IP", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer
		err := Run(t.Context(), []string{"unban"}, "test", io.Discard, &stderr)

		require.Error(t, err)
		assert.NotEmpty(t, stderr.String())
	})

	t.Run("ban rejects invalid IP before sending a request", func(t *testing.T) {
		t.Parallel()

		var requests atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer server.Close()

		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"ban", "203.0.113.10", "not-an-ip",
			"--duration", "1h",
			"--reason", "incident",
			"--admin-token", "admin",
			"--application-url", server.URL,
		}, "test", &stdout, &stderr)

		require.ErrorContains(t, err, `invalid IP address "not-an-ip"`)
		assert.Zero(t, requests.Load())
		assert.Empty(t, stdout.String())
	})

	t.Run("unban rejects invalid IP before sending a request", func(t *testing.T) {
		t.Parallel()

		var requests atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer server.Close()

		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"unban", "203.0.113.10", "not-an-ip",
			"--admin-token", "admin",
			"--application-url", server.URL,
		}, "test", &stdout, &stderr)

		require.ErrorContains(t, err, `invalid IP address "not-an-ip"`)
		assert.Zero(t, requests.Load())
		assert.Empty(t, stdout.String())
	})

	t.Run("ban canonicalizes and deduplicates addresses before requesting", func(t *testing.T) {
		t.Parallel()

		var received []string
		var receivedMu sync.Mutex
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var payload struct {
				// IP is the reported client address, which may be absent in an event.
				IP string `json:"ipAddress"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); !assert.NoError(t, err) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			receivedMu.Lock()
			received = append(received, payload.IP)
			receivedMu.Unlock()
			_, _ = w.Write([]byte(`{"decision":{"id":"018f1234-5678-7000-8000-000000000003"},"sources":[],"deliveries":[]}`))
		}))
		defer server.Close()

		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"ban", "::ffff:203.0.113.10", "203.0.113.10", "203.0.113.20",
			"--duration", "1h",
			"--reason", "incident",
			"--admin-token", "admin",
			"--application-url", server.URL,
		}, "test", &stdout, &stderr)

		require.NoError(t, err, stderr.String())

		receivedMu.Lock()

		assert.Equal(t, []string{"203.0.113.10", "203.0.113.20"}, received)

		receivedMu.Unlock()

		assert.Equal(t, "Banned 203.0.113.10\nBanned 203.0.113.20\n", stdout.String())
	})

	t.Run("unban canonicalizes and deduplicates addresses before requesting", func(t *testing.T) {
		t.Parallel()

		var deletes atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				_, _ = w.Write([]byte(`{"items":[{"decision":{"id":"018f1234-5678-7000-8000-000000000003","ipAddress":"203.0.113.10"}}]}`))
			case http.MethodPost:
				deletes.Add(1)

				assert.Equal(t, "/bans/018f1234-5678-7000-8000-000000000003/release", r.URL.Path)

				_, _ = w.Write([]byte(`{"decision":{"state":"unbanned"},"sources":[],"deliveries":[]}`))
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		}))
		defer server.Close()

		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"unban", "::ffff:203.0.113.10", "203.0.113.10",
			"--admin-token", "admin",
			"--application-url", server.URL,
		}, "test", &stdout, &stderr)

		require.NoError(t, err, stderr.String())
		assert.EqualValues(t, 1, deletes.Load())
		assert.Equal(t, "Unbanned 203.0.113.10\n", stdout.String())
	})

	t.Run("ban rejects blank reason during flag parsing", func(t *testing.T) {
		t.Parallel()

		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"ban", "203.0.113.10",
			"--duration", "1h",
			"--reason", "   ",
			"--admin-token", "test-secret",
		}, "test", &stdout, &stderr)

		require.ErrorContains(t, err, "reason")
		require.ErrorContains(t, err, "must not be blank")
		assert.Equal(t, err.Error()+"\n", stderr.String())
		assert.Empty(t, stdout.String())
	})

	t.Run("ban rejects a duration shorter than one second", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"ban", "203.0.113.10",
			"--duration", "500ms",
			"--reason", "incident",
		}, "test", io.Discard, &stderr)

		require.Error(t, err)
		assert.NotEmpty(t, stderr.String())
	})

	t.Run("unban rejects decision IDs as positional input", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer
		err := Run(t.Context(), []string{"unban", "decision-uuid"}, "test", io.Discard, &stderr)

		require.ErrorContains(t, err, "decision-uuid")
		assert.NotEmpty(t, stderr.String())
	})

	t.Run("ban rejects an overlong reason before sending a request", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"ban", "203.0.113.10",
			"--duration", "1h",
			"--reason", strings.Repeat("x", bans.MaxReasonLength+1),
		}, "test", io.Discard, &stderr)

		require.ErrorContains(t, err, "reason")
		assert.NotEmpty(t, stderr.String())
	})

	t.Run("ban rejects excessive duration before sending a request", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"ban", "203.0.113.10",
			"--duration", "744h",
			"--reason", "incident",
		}, "test", io.Discard, &stderr)

		require.Error(t, err)
		assert.NotEmpty(t, stderr.String())
	})
}

// adminReadServer simulates the authenticated administrative read endpoints.
func adminReadServer(t *testing.T) *httptest.Server {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer admin-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		switch r.URL.Path {
		case "/bans/018f1234-5678-7000-8000-000000000001/deliveries":
			_, _ = w.Write([]byte(`{"decision":{"id":"018f1234-5678-7000-8000-000000000001","ipAddress":"203.0.113.10","state":"banned"},"sources":[{"kind":"manual","reason":"incident one"}],"deliveries":[]}`))
		case "/bans/018f1234-5678-7000-8000-000000000002/deliveries":
			_, _ = w.Write([]byte(`{"decision":{"id":"018f1234-5678-7000-8000-000000000002","ipAddress":"203.0.113.11","state":"banned"},"sources":[{"kind":"manual","reason":"incident two"}],"deliveries":[]}`))
		case "/bans":
			_, _ = w.Write([]byte(`{"items":[{"decision":{"id":"018f1234-5678-7000-8000-000000000001","ipAddress":"203.0.113.10","state":"banned"},"reason":"incident one","sources":[{"kind":"manual","reason":"incident one"}],"deliveries":[]}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	t.Cleanup(server.Close)

	return server
}

func TestInspectMultiple(t *testing.T) {
	t.Parallel()

	t.Run("default YAML displays multiple decisions in request order", func(t *testing.T) {
		t.Parallel()

		server := adminReadServer(t)
		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{"inspect", "018f1234-5678-7000-8000-000000000002", "018f1234-5678-7000-8000-000000000001", "--application-url", server.URL, "--admin-token", "admin-secret"}, "test", &stdout, &stderr)
		require.NoError(t, err, stderr.String())

		var views []model.Record
		require.NoError(t, yaml.Load(stdout.Bytes(), &views))
		require.Len(t, views, 2)
		assert.Equal(t, "018f1234-5678-7000-8000-000000000002", views[0].Decision.ID)
		assert.Equal(t, "018f1234-5678-7000-8000-000000000001", views[1].Decision.ID)
		require.Len(t, views[0].Sources, 1)
		assert.Equal(t, model.SourceManual, views[0].Sources[0].Kind)
	})

	t.Run("JSON always returns an array, including for one ID", func(t *testing.T) {
		t.Parallel()

		server := adminReadServer(t)
		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{"inspect", "018f1234-5678-7000-8000-000000000001", "--application-url", server.URL, "--admin-token", "admin-secret", "--output", "json"}, "test", &stdout, &stderr)
		require.NoError(t, err, stderr.String())

		var views []model.Record
		require.NoError(t, json.Unmarshal(stdout.Bytes(), &views))
		require.Len(t, views, 1)
		assert.Equal(t, "018f1234-5678-7000-8000-000000000001", views[0].Decision.ID)
		require.Len(t, views[0].Sources, 1)
		assert.Equal(t, "incident one", views[0].Sources[0].Reason)
		assert.NotContains(t, stdout.String(), `"failures"`)
	})

	t.Run("JSON preserves requested order for multiple IDs", func(t *testing.T) {
		t.Parallel()

		server := adminReadServer(t)
		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{"--output", "json", "inspect", "018f1234-5678-7000-8000-000000000002", "018f1234-5678-7000-8000-000000000001", "--application-url", server.URL, "--admin-token", "admin-secret"}, "test", &stdout, &stderr)
		require.NoError(t, err, stderr.String())

		var views []model.Record
		require.NoError(t, json.Unmarshal(stdout.Bytes(), &views))
		require.Len(t, views, 2)
		assert.Equal(t, "018f1234-5678-7000-8000-000000000002", views[0].Decision.ID)
		assert.Equal(t, "incident two", views[0].Sources[0].Reason)
		assert.Equal(t, "018f1234-5678-7000-8000-000000000001", views[1].Decision.ID)
	})

	t.Run("YAML returns a sequence", func(t *testing.T) {
		t.Parallel()

		server := adminReadServer(t)
		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{"inspect", "018f1234-5678-7000-8000-000000000001", "018f1234-5678-7000-8000-000000000002", "--application-url", server.URL, "--admin-token", "admin-secret", "--output", "yaml"}, "test", &stdout, &stderr)
		require.NoError(t, err, stderr.String())

		var views []model.Record
		require.NoError(t, yaml.Load(stdout.Bytes(), &views))
		require.Len(t, views, 2)
		assert.Equal(t, "018f1234-5678-7000-8000-000000000001", views[0].Decision.ID)
		assert.Equal(t, "018f1234-5678-7000-8000-000000000002", views[1].Decision.ID)
	})

	t.Run("missing ID fails without partial output", func(t *testing.T) {
		t.Parallel()

		server := adminReadServer(t)
		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{"inspect", "018f1234-5678-7000-8000-000000000001", "018f1234-5678-7000-8000-000000000099", "--application-url", server.URL, "--admin-token", "admin-secret", "--output", "json"}, "test", &stdout, &stderr)

		require.ErrorContains(t, err, "018f1234-5678-7000-8000-000000000099")
		assert.Empty(t, stdout.String())
		assert.Equal(t, err.Error()+"\n", stderr.String())
	})

	t.Run("missing administrator token is rejected", func(t *testing.T) {
		t.Parallel()

		server := adminReadServer(t)
		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{"inspect", "018f1234-5678-7000-8000-000000000001", "--application-url", server.URL}, "test", &stdout, &stderr)

		require.ErrorContains(t, err, "admin-token")
		assert.Empty(t, stdout.String())
	})

	t.Run("database flag is no longer accepted", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer
		err := Run(t.Context(), []string{"inspect", "018f1234-5678-7000-8000-000000000001", "--database", "warden.db"}, "test", io.Discard, &stderr)

		require.Error(t, err)
		assert.Contains(t, stderr.String(), "database")
	})
}

func TestListActiveHTTP(t *testing.T) {
	t.Parallel()

	t.Run("retrieves active bans with authenticated GET", func(t *testing.T) {
		t.Parallel()

		server := adminReadServer(t)
		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{"list-active", "--application-url", server.URL, "--admin-token", "admin-secret", "-o", "json"}, "test", &stdout, &stderr)
		require.NoError(t, err, stderr.String())

		var views []model.BanSummary
		require.NoError(t, json.Unmarshal(stdout.Bytes(), &views))
		require.Len(t, views, 1)
		assert.Equal(t, "018f1234-5678-7000-8000-000000000001", views[0].Decision.ID)
		assert.Equal(t, "incident one", views[0].Reason)
	})

	t.Run("unauthenticated requests fail without output", func(t *testing.T) {
		t.Parallel()

		server := adminReadServer(t)
		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{"list-active", "--application-url", server.URL, "--admin-token", "wrong"}, "test", &stdout, &stderr)

		require.ErrorContains(t, err, "401")
		assert.Empty(t, stdout.String())
		assert.Equal(t, err.Error()+"\n", stderr.String())
	})

	t.Run("database flag is no longer accepted", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer
		err := Run(t.Context(), []string{"list-active", "--database", "warden.db"}, "test", io.Discard, &stderr)

		require.Error(t, err)
		assert.Contains(t, stderr.String(), "database")
	})
}

func TestMaintenanceCommand(t *testing.T) {
	t.Parallel()

	t.Run("root help lists maintenance", func(t *testing.T) {
		t.Parallel()

		var stdout bytes.Buffer
		require.NoError(t, Run(t.Context(), []string{"--help"}, "test", &stdout, io.Discard))
		assert.Contains(t, stdout.String(), "maintenance")
	})

	t.Run("requires an explicit maintenance subcommand", func(t *testing.T) {
		t.Parallel()

		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{"maintenance"}, "test", &stdout, &stderr)

		require.Error(t, err)
		assert.Contains(t, stderr.String(), "status")
		assert.Contains(t, stderr.String(), "prune")
		assert.Contains(t, stderr.String(), "optimize")
	})

	t.Run("status help displays admin flags", func(t *testing.T) {
		t.Parallel()

		var stdout bytes.Buffer
		require.NoError(t, Run(t.Context(), []string{"maintenance", "status", "--help"}, "test", &stdout, io.Discard))
		assert.Contains(t, stdout.String(), "--admin-token")
		assert.Contains(t, stdout.String(), "--application-url")
		assert.NotContains(t, stdout.String(), "--database")
	})

	t.Run("status encodes API response as JSON", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodGet, r.Method)
			assert.Equal(t, "/system", r.URL.Path)
			assert.Equal(t, "Bearer admin-secret", r.Header.Get("Authorization"))

			_, _ = w.Write([]byte(`{"maintenance":{"prune":{},"optimize":{},"pruneInterval":"1h0m0s","optimizeInterval":"24h0m0s"}}`))
		}))
		defer server.Close()

		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"maintenance", "status", "--application-url", server.URL,
			"--admin-token", "admin-secret", "--output", "json",
		}, "test", &stdout, &stderr)
		require.NoError(t, err, stderr.String())
		assert.Contains(t, stdout.String(), `"pruneInterval": "1h0m0s"`)
	})

	t.Run("status rejects positional arguments", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer

		err := Run(t.Context(), []string{
			"maintenance", "status", "unexpected", "--admin-token", "admin-secret",
		}, "test", io.Discard, &stderr)

		require.ErrorContains(t, err, "accepts no positional arguments")
		assert.Contains(t, stderr.String(), "accepts no positional arguments")
	})

	t.Run("prune rejects positional arguments", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer

		err := Run(t.Context(), []string{
			"maintenance", "prune", "unexpected", "--admin-token", "admin-secret",
		}, "test", io.Discard, &stderr)

		require.ErrorContains(t, err, "accepts no positional arguments")
		assert.Contains(t, stderr.String(), "accepts no positional arguments")
	})

	t.Run("optimize rejects positional arguments", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer

		err := Run(t.Context(), []string{
			"maintenance", "optimize", "unexpected", "--admin-token", "admin-secret",
		}, "test", io.Discard, &stderr)

		require.ErrorContains(t, err, "accepts no positional arguments")
		assert.Contains(t, stderr.String(), "accepts no positional arguments")
	})
}

// TestAdminClientFlags verifies that parsed CLI settings reach the administrative client.
func TestAdminClientFlags(t *testing.T) {
	t.Parallel()

	t.Run("help exposes limits on ordinary administration commands", func(t *testing.T) {
		t.Parallel()

		var stdout bytes.Buffer
		require.NoError(t, Run(t.Context(), []string{"list-active", "--help"}, "test", &stdout, io.Discard))

		assert.Contains(t, stdout.String(), "--request-timeout")
		assert.Contains(t, stdout.String(), "--maintenance-timeout")
		assert.Contains(t, stdout.String(), "--max-response-bytes")
	})

	t.Run("help exposes limits on maintenance operations", func(t *testing.T) {
		t.Parallel()

		var stdout bytes.Buffer
		require.NoError(t, Run(t.Context(), []string{"maintenance", "prune", "--help"}, "test", &stdout, io.Discard))

		assert.Contains(t, stdout.String(), "--request-timeout")
		assert.Contains(t, stdout.String(), "--maintenance-timeout")
		assert.Contains(t, stdout.String(), "--max-response-bytes")
	})

	t.Run("ordinary requests enforce configured response size", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{ "items":[]}`)
		}))
		t.Cleanup(server.Close)

		var stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"list-active",
			"--application-url=" + server.URL,
			"--admin-token=secret",
			"--max-response-bytes=2",
		}, "test", io.Discard, &stderr)

		require.ErrorContains(t, err, "application response exceeds 2 bytes")
		assert.Equal(t, err.Error()+"\n", stderr.String())
	})

	t.Run("ordinary requests accept a sufficiently large limit", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{ "items":[]}`)
		}))
		t.Cleanup(server.Close)

		var stdout bytes.Buffer
		err := Run(t.Context(), []string{
			"list-active",
			"--application-url=" + server.URL,
			"--admin-token=secret",
			"--max-response-bytes=13",
			"--output=json",
		}, "test", &stdout, io.Discard)

		require.NoError(t, err)
		assert.Contains(t, stdout.String(), "[]")
	})

	t.Run("maintenance requests enforce configured response size", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/system", r.URL.Path)

			_, _ = io.WriteString(w, `{"maintenance":{"prune":{},"optimize":{}}}`)
		}))
		t.Cleanup(server.Close)

		var stderr bytes.Buffer
		err := Run(t.Context(), []string{
			"maintenance", "status",
			"--application-url=" + server.URL,
			"--admin-token=secret",
			"--max-response-bytes=8",
		}, "test", io.Discard, &stderr)

		require.ErrorContains(t, err, "application response exceeds 8 bytes")
		assert.Equal(t, err.Error()+"\n", stderr.String())
	})

	t.Run("manual ban uses the configured response size", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodPost, r.Method)

			_, _ = io.WriteString(w, `{"decision":{"id":"018f1234-5678-7000-8000-000000000001"},"sources":[],"deliveries":[]}`)
		}))
		t.Cleanup(server.Close)

		err := Run(t.Context(), []string{
			"ban", "203.0.113.10",
			"--duration=1h",
			"--reason=investigation",
			"--application-url=" + server.URL,
			"--admin-token=secret",
			"--max-response-bytes=2",
		}, "test", io.Discard, io.Discard)

		require.ErrorContains(t, err, "application response exceeds 2 bytes")
	})

	t.Run("manual unban uses the configured response size", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodGet, r.Method)

			_, _ = io.WriteString(w, "[]")
		}))
		t.Cleanup(server.Close)

		err := Run(t.Context(), []string{
			"unban", "203.0.113.10",
			"--application-url=" + server.URL,
			"--admin-token=secret",
			"--max-response-bytes=1",
		}, "test", io.Discard, io.Discard)

		require.ErrorContains(t, err, "application response exceeds 1 bytes")
	})

	t.Run("decision inspection uses the configured response size", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/bans/018f1234-5678-7000-8000-000000000001/deliveries", r.URL.Path)

			_, _ = io.WriteString(w, `{"decision":{"id":"018f1234-5678-7000-8000-000000000001"},"sources":[],"deliveries":[]}`)
		}))
		t.Cleanup(server.Close)

		err := Run(t.Context(), []string{
			"inspect", "018f1234-5678-7000-8000-000000000001",
			"--application-url=" + server.URL,
			"--admin-token=secret",
			"--max-response-bytes=2",
		}, "test", io.Discard, io.Discard)

		require.ErrorContains(t, err, "application response exceeds 2 bytes")
	})

	t.Run("ordinary requests use the configured timeout", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))
		t.Cleanup(server.Close)

		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()

		start := time.Now()
		err := Run(ctx, []string{
			"list-active",
			"--application-url=" + server.URL,
			"--admin-token=secret",
			"--request-timeout=20ms",
		}, "test", io.Discard, io.Discard)

		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Less(t, time.Since(start), 750*time.Millisecond)
	})

	t.Run("maintenance requests use their independent timeout", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))
		t.Cleanup(server.Close)

		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()

		start := time.Now()
		err := Run(ctx, []string{
			"maintenance", "status",
			"--application-url=" + server.URL,
			"--admin-token=secret",
			"--maintenance-timeout=20ms",
		}, "test", io.Discard, io.Discard)

		require.True(t, errors.Is(err, context.DeadlineExceeded), "expected a maintenance timeout, got: %v", err)
		assert.Less(t, time.Since(start), 750*time.Millisecond)
	})
}

func TestQuietOutput(t *testing.T) {
	t.Parallel()

	t.Run("quiet and output are mutually exclusive", func(t *testing.T) {
		t.Parallel()

		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{"ban", "203.0.113.10", "--duration=1h", "--reason=test", "--output=json", "-q"}, "test", &stdout, &stderr)

		require.Error(t, err)
		assert.Contains(t, stderr.String(), "output-mode")
		assert.Empty(t, stdout.String())
	})

	t.Run("quiet suppresses successful output", func(t *testing.T) {
		t.Parallel()

		var requests atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			_, _ = w.Write([]byte(`{"decision":{"id":"018f1234-5678-7000-8000-000000000001"}}`))
		}))
		defer server.Close()

		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{"ban", "203.0.113.10", "--duration=1h", "--reason=test", "-q", "--application-url", server.URL, "--admin-token=test"}, "test", &stdout, &stderr)
		require.NoError(t, err)
		assert.EqualValues(t, 1, requests.Load())
		assert.Empty(t, stdout.String())
		assert.Empty(t, stderr.String())
	})

	t.Run("quiet retains errors and failure result", func(t *testing.T) {
		t.Parallel()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer server.Close()

		var stdout, stderr bytes.Buffer
		err := Run(t.Context(), []string{"ban", "203.0.113.10", "--duration=1h", "--reason=test", "--quiet", "--application-url", server.URL, "--admin-token=test"}, "test", &stdout, &stderr)

		require.ErrorContains(t, err, "503")
		assert.Empty(t, stdout.String())
		assert.Equal(t, err.Error()+"\n", stderr.String())
	})
}

// TestCommandErrorReporting verifies execution errors are reported exactly once by their command.
func TestCommandErrorReporting(t *testing.T) {
	t.Parallel()

	t.Run("unban reports API failure", func(t *testing.T) {
		t.Parallel()

		server := unavailableServer(t)
		var stdout, stderr bytes.Buffer

		err := Run(t.Context(), []string{
			"unban", "203.0.113.10", "--application-url", server.URL,
			"--admin-token", "test-secret",
		}, "test", &stdout, &stderr)

		require.ErrorContains(t, err, "503")
		assert.Equal(t, err.Error()+"\n", stderr.String())
		assert.Empty(t, stdout.String())
	})

	t.Run("maintenance status reports API failure", func(t *testing.T) {
		t.Parallel()

		server := unavailableServer(t)
		var stdout, stderr bytes.Buffer

		err := Run(t.Context(), []string{
			"maintenance", "status", "--application-url", server.URL,
			"--admin-token", "test-secret",
		}, "test", &stdout, &stderr)

		require.ErrorContains(t, err, "503")
		assert.Equal(t, err.Error()+"\n", stderr.String())
		assert.Empty(t, stdout.String())
	})

	t.Run("maintenance prune reports API failure", func(t *testing.T) {
		t.Parallel()

		server := unavailableServer(t)
		var stdout, stderr bytes.Buffer

		err := Run(t.Context(), []string{
			"maintenance", "prune", "--application-url", server.URL,
			"--admin-token", "test-secret",
		}, "test", &stdout, &stderr)

		require.ErrorContains(t, err, "503")
		assert.Equal(t, err.Error()+"\n", stderr.String())
		assert.Empty(t, stdout.String())
	})

	t.Run("maintenance optimize reports API failure", func(t *testing.T) {
		t.Parallel()

		server := unavailableServer(t)
		var stdout, stderr bytes.Buffer

		err := Run(t.Context(), []string{
			"maintenance", "optimize", "--application-url", server.URL,
			"--admin-token", "test-secret",
		}, "test", &stdout, &stderr)

		require.ErrorContains(t, err, "503")
		assert.Equal(t, err.Error()+"\n", stderr.String())
		assert.Empty(t, stdout.String())
	})

	t.Run("retry delivery reports API failure", func(t *testing.T) {
		t.Parallel()

		server := unavailableServer(t)
		var stdout, stderr bytes.Buffer

		err := Run(t.Context(), []string{
			"retry-delivery", "018f1234-5678-7000-8000-000000000001", "edge",
			"--revision", "1", "--actor", "operator",
			"--application-url", server.URL, "--admin-token", "test-secret",
		}, "test", &stdout, &stderr)

		require.ErrorContains(t, err, "503")
		assert.Equal(t, err.Error()+"\n", stderr.String())
		assert.Empty(t, stdout.String())
	})

	t.Run("rules inspect reports unknown rule in quiet mode", func(t *testing.T) {
		t.Parallel()

		var stdout, stderr bytes.Buffer

		err := Run(t.Context(), []string{
			"rules", "inspect", "builtin.unknown", "--quiet",
		}, "test", &stdout, &stderr)

		require.ErrorContains(t, err, "unknown built-in rule")
		assert.Equal(t, err.Error()+"\n", stderr.String())
		assert.Empty(t, stdout.String())
	})

	t.Run("rules list reports output failure", func(t *testing.T) {
		t.Parallel()

		var stderr bytes.Buffer

		err := Run(t.Context(), []string{
			"rules", "list", "--output", "json",
		}, "test", failingOutputWriter{}, &stderr)

		require.ErrorIs(t, err, io.ErrClosedPipe)
		assert.Equal(t, err.Error()+"\n", stderr.String())
	})
}

// unavailableServer returns an HTTP server that rejects each request.
func unavailableServer(t *testing.T) *httptest.Server {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)

	return server
}

// failingOutputWriter simulates a closed output stream.
type failingOutputWriter struct{}

// Write returns the simulated output failure without writing bytes.
func (failingOutputWriter) Write([]byte) (int, error) {
	return 0, io.ErrClosedPipe
}
