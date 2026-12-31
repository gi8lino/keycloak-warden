# Configuration

Warden separates **security policy and destinations** (YAML) from **runtime settings and secrets** (flags or environment variables).

## Detection rules and destinations

```yaml
manual:
  destinations: [edge]
  notify: [slack-bot]

rules:
  builtin.brute-force:
    enabled: true
    actions:
      ban:
        duration: 15m
        destinations: [edge]
      notify: [slack-bot]
  builtin.password-spraying:
    enabled: true
    actions:
      notify: [slack-bot]

delivery:
  max-attempts: 3
  retry-initial-delay: 10s
  retry-max-delay: 5m
destinations:
  cloudflare:
    edge:
      zone-id: env:CLOUDFLARE_ZONE_ID
      api-token: env:CLOUDFLARE_API_TOKEN
  webhook:
    slack-bot:
      send-resolved: true
      preset: builtin:slack-bot
      headers:
        Authorization: env:SLACK_AUTHORIZATION
      template-vars:
        channel: env:SLACK_CHANNEL
```

The top-level `delivery` section holds shared retry settings; `destinations` contains only typed provider groups. Destination names are globally unique, case-sensitive, at most 128 bytes and cannot contain whitespace or control characters. References use the exact configured name, such as `edge`, without a provider prefix. Cloudflare supports enforcement only. A webhook defaults to `role: notification`; set `role: enforcement` for a webhook receiving desired ban decisions. A name cannot serve both roles. Use distinct names and appropriate templates for distinct roles.

Cloudflare and webhook requests always include `User-Agent: warden/<version>` (for example, `warden/1.2.3`). Startup builds this value once from the application build version, removing a leading `v`; development builds use `warden/dev`. It is not configurable, and webhook `headers` cannot override or remove it, regardless of header-name casing.

Every automatic ban selects its own duration and destinations. Only IP-grouped rules may ban. Omitted `ban` means monitoring only, including for all built-ins. Positive ban durations require explicit destinations. Manual bans use `manual.destinations` unless the operator selects destinations explicitly. Without defaults, operators must select at least one enforcement destination. Manual release uses all active persisted destinations unless explicitly scoped; it never uses manual ban defaults. `manual.notify` supplies defaults for both operations; explicit empty notification lists suppress notifications.

A destination can retain a shorter or longer ban for the same IP than another destination. Its expiry, desired revision, acknowledgement and retry budget are independent. Overlapping sources for the same destination use the latest active expiry.

See [Detection rules](detection-rules.md) and [Built-in rules](builtin-rules.md) for selectors, counting and overrides. One to 64 enabled rules are required.

## Notifications

`actions.notify` and `manual.notify` select occurrence notification webhooks. Notifications are independent of enforcement and report committed requests, not confirmation of remote blocking. Automatic renewal does not produce a separate occurrence notification. Set `send-resolved: true` on a notification destination to receive automatic ban expiry notifications (default `false`). Enforcement webhooks must not enable this option. Observe-only mode still produces incident notifications.

The default payload is a notification envelope with `id`, `kind`, `at` and exactly one of `incident`, `manual`, or `expiry`. The kind is `incident`, `manual-ban`, `manual-release`, or `ban-expired`. Manual actions contain the aggregate `decision`, selected `destinations`, and for a manual ban, `reason` and `requestedUntil`. An expiry contains the resulting aggregate `decision` and the expired enforcement `destinations`. Templates receive the typed envelope under `.Payload` and variables under `.Vars`; `.Payload.Incident`, `.Payload.Manual`, and `.Payload.Expiry` are mutually exclusive. All built-in presets support all four kinds.

### Built-in notification presets

Set `preset` on a notification webhook to use an embedded JSON body without mounting template files. Enforcement destinations cannot select notification presets.

| Preset                  | Required settings                                                         | Defaults                                                                                          |
| ----------------------- | ------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `builtin:slack-webhook` | `url`                                                                     | Slack incoming webhook message                                                                    |
| `builtin:slack-bot`     | `headers.Authorization` (including `Bearer `) and `template-vars.channel` | Slack Chat API endpoint and a JSON check requiring `/ok` to equal true, with errors from `/error` |
| `builtin:msteams`       | `url`                                                                     | Adaptive Card for Teams Workflows                                                                 |

Explicit `url`, `body-template` and `response` settings replace their respective defaults. Only override the bot URL with a trusted endpoint because it receives your authorization header. Existing webhooks without a preset retain their behavior.

When a real ban incident or manual ban queues notifications, Warden records opted-in recipients for each affected enforcement destination. It retains the deduplicated union of these recipients until that destination's final source expires or is manually released. An expired source with another active source produces no notification. Each effective timed release produces one occurrence for its own recipients, even if another destination still bans the IP. Manual releases use the existing explicit/default notification selection and clear the corresponding expiry subscriptions without creating expiry messages. `notify: []` does not add expiry subscriptions. Observe-only incidents do not create subscriptions.

Recipient eligibility is captured when the original occurrence is queued. Restarting with different rules or `send-resolved: false` does not discard previously recorded subscriptions. Keep templates capable of rendering `ban-expired` until those subscriptions and pending deliveries drain. To retire or reassign a subscribed notification destination, first release or expire its associated bans and drain pending deliveries. Earlier bans created before this feature have no reconstructed subscriptions.

Occurrence jobs are queued atomically with their originating transaction and retain immutable snapshots. The notification worker preserves FIFO ordering within each destination. Pending jobs survive restart; delivered and exhausted jobs are retained according to `--incident-retention`. Explicit retries preserve lifetime attempt history. Delivery is at-least-once until acknowledged or exhausted.

All configured destinations are constructed at startup (enforcement credentials are not resolved in observe-only mode). Even destinations not referenced by a rule can be selected for manual actions. To retire a destination, remove policy references, drain its outstanding notifications or release its bans, and then remove the definition. Outstanding obligations prevent removal or identity reassignment. Credential rotation is independent of identity. Header-based or receiver-side routing changes remain the operator's responsibility.

## Webhook destinations

### Templated webhook bodies

Each enforcement destination gets **3 total attempts per decision revision** by default, including the first delivery. Set `delivery.max-attempts` to change the shared limit, or set `max-attempts` on an individual webhook or Cloudflare destination. Limits must be positive integers. For example:

```yaml
delivery:
  max-attempts: 4
destinations:
  webhook:
    firewall:
      role: enforcement
      url: env:FIREWALL_WEBHOOK_URL
      max-attempts: 2
      headers:
        Authorization: env:FIREWALL_AUTHORIZATION
      body-template: file:/config/templates/firewall.json.tmpl
```

After the last failure, `inspect` shows `exhausted` and the worker stops retrying that delivery. A new revision has its own budget. Restarting preserves completed attempts. Raising the limit and restarting makes an exhausted **current** revision eligible again. An exhausted release means the destination has not acknowledged the unban. Retry limits belong to the runtime targets, not the database; SQLite stores only per-destination delivery history and state.

`body-template` is optional for each webhook target. Without it, Warden sends the decision or notification JSON according to its selected role. With it, Warden resolves the **template contents** at startup (`file:`, `env:`, or `literal:`), compiles them with [Notifykit text templates](https://github.com/containeroo/notifykit), and renders JSON separately for each delivered payload. Restart Warden to reload template files.

For example, `/config/templates/firewall.json.tmpl`:

```json
{"address": {{ .Payload.IP | json }}, "state": {{ .Payload.State | json }}, "revision": {{ .Payload.Revision }}}
```

A webhook can declare `template-vars` as a map of names to string values. Warden resolves them at startup using the destination resolver, including `env:`, `file:`, and `literal:` references. Reference them as `.Vars.name` in the template and use the `json` helper when rendering strings. Missing environment references fail startup.

Decision templates use `.Payload.ID`, `.Payload.Revision`, `.Payload.IP`, `.Payload.State`, and `.Payload.ExpiresAt`. Notification templates branch on `.Payload.Kind`; detection fields are under `.Payload.Incident` and manual action fields under `.Payload.Manual`, and expiry fields under `.Payload.Expiry`. Use the `json` helper for all dynamic strings to ensure correct escaping. Rendered bodies must be valid JSON and cannot exceed 64 KiB. Warden checks both `banned` and `unbanned` outputs and representative incident and manual-action notifications at startup (plus full and partial expiry for opted-in destinations); later rendering errors are reported as delivery failures and retried by the existing worker.

### Webhook response validation (optional)

By default, webhook destinations acknowledge **any HTTP 2xx** response without reading its body. A `response` section opts a single webhook into Notifykit's response rules. Warden parses the YAML, while [Notifykit's `response` package](https://github.com/containeroo/notifykit/tree/main/response) evaluates the HTTP status and response body.

An accepted status range and a plain-text matcher can be configured together or separately:

```yaml
response:
  status-codes: "200-204,207"
  text:
    equals: "ok"
```

Use `text.contains` instead of `text.equals` for substring matching. A text matcher intentionally allows the response text to appear as a truncated, sanitized failure detail. JSON also supports nested pointers (for example `/result/delivery/accepted`) and array indices (for example `/results/0/status`):

```yaml
response:
  json:
    pointer: /result/delivery/accepted
    equals: true
    error-pointer: /error/details/message
```

Rules follow these conditions:

- `status-codes` accepts comma-separated HTTP codes and inclusive ranges; when omitted, the default is 200–299. An explicit list overrides this default, so `status-codes: "202"` rejects HTTP 200.
- `text` and `json` are mutually exclusive. Text must specify exactly one of `equals` or `contains`.
- `json.equals` is required when `json` is configured. JSON values retain their types: YAML `true`, `"true"`, and `null` are different expectations. Missing pointer values and invalid JSON fail validation.
- Invalid rules fail startup. Response bodies are read only for body matchers and are limited to **64 KiB**. Large bodies fail delivery rather than being partially matched.
- Response validation failures follow the same retry policy as HTTP status failures.

## Secrets and value resolution

Warden resolves destination values once on startup using [Resolver](https://github.com/containeroo/resolver). Use `env:NAME`, `secret:/path/to/mounted-secret`, `file:/path/to/value`, or a literal value. `literal:` escapes a value that would otherwise look like a resolver reference.

Use `secret:` for mounted Kubernetes or Docker secret files. It removes trailing CR/LF while preserving spaces and tabs; no Kubernetes API access is needed. `file:` uses Resolver’s default behavior, trimming surrounding whitespace. Replace existing `file:` secret references with `secret:` if their surrounding spaces must be preserved. Restart Warden after changing a mounted secret.

For webhook targets, **HTTPS is required** except when explicitly addressing loopback hosts such as `localhost` or `127.0.0.1`. Redirects are not followed. The `Content-Type` header is reserved; Warden sends JSON with `application/json`. Webhooks have no built-in outbound signing, so supply an authentication header if needed. Templates should be treated as trusted configuration, not user-supplied content.

Inbound requests from Snitch are separately protected by the `--snitch-secret` HMAC key. **Never expose this secret in the public documentation or commit it to the repository.**

## Credential lengths and generation

Warden uses two independent deployment credentials:

| Flag              | Environment variable    | Required length and format                                                     | Recommended generation |
| ----------------- | ----------------------- | ------------------------------------------------------------------------------ | ---------------------- |
| `--snitch-secret` | `WARDEN__SNITCH_SECRET` | Required, nonblank; no enforced minimum length                                 | `openssl rand -hex 32` |
| `--admin-token`   | `WARDEN__ADMIN_TOKEN`   | Empty disables the administrative API; no enforced minimum length when enabled | `openssl rand -hex 32` |

Generate each credential independently, once per deployment:

```sh
openssl rand -hex 32 # Snitch signing secret
openssl rand -hex 32 # Warden administrator token
```

Each command produces 32 cryptographically random bytes encoded as 64 hexadecimal ASCII characters. This is the recommended strength, not a length enforced by Warden. Use the generated text verbatim, without decoding it, surrounding whitespace, or a trailing newline. Use a distinct value for each credential. The Snitch secret must match `KC_SPI_EVENTS_LISTENER__SNITCH__WEBHOOK_SECRET` in Keycloak; the administrator token must match the value used by the administrative CLI, API clients, and Warden Web UI (`WARDEN_WEBUI__WARDEN_ADMIN_TOKEN`). Do not generate a new token separately for each consumer. Store the values in your secret manager and use secret-backed environment variables instead of passing credentials on the command line in production.

Cloudflare API tokens, Slack bot tokens and webhook URLs are issued by their respective providers; their credential formats and lengths are not defined by Warden. A Cloudflare zone ID is a 32-character hexadecimal identifier, not an API token.

## Runtime flags

Run Warden with:

```sh
warden serve \
  --config=warden.yaml \
  --database=/data/warden.db \
  --listen-address=:8080 \
  --management-listen-address=:8081 \
  --snitch-secret="$SNITCH_SECRET" \
  --admin-token="$WARDEN_ADMIN_TOKEN" \
  --metrics \
  --prune-interval=24h \
  --optimize-interval=24h \
  --incident-retention=720h
```

{code highlight="4-7,9-11" note="4-5:Separate listeners for ingestion and management endpoints." note="6:Required shared HMAC secret for incoming Snitch events." note="7:Optional bearer token enabling the manual-ban HTTP API." note="9-10:Independent pruning and optimization schedules." note="11:Incident and terminal notification retention." reference-position="right" reference-color="blue" line-numbers="true"}

| Flag                          | Default          | Purpose                                                                            |
| ----------------------------- | ---------------- | ---------------------------------------------------------------------------------- |
| `--config`                    | `warden.yaml`    | YAML rules and destinations                                                        |
| `--database`                  | `warden.db`      | SQLite database path                                                               |
| `--snitch-secret`             | Required         | Nonblank shared Snitch HMAC key; see credential generation above                   |
| `--admin-token`               | Empty            | Enables authenticated administrative API when set; see credential generation above |
| `--listen-address`            | `127.0.0.1:8080` | Application listener                                                               |
| `--management-listen-address` | `127.0.0.1:8081` | Health and metrics listener                                                        |
| `--route-prefix`              | Empty            | Prefix for application routes                                                      |
| `--observe-only`              | Off              | Record hypothetical bans without enforcement                                       |
| `--metrics`                   | Off              | Prometheus exposition and instrumentation                                          |
| `--access-log`                | Off              | HTTP access logs                                                                   |
| `--debug`                     | Off              | Diagnostic logging                                                                 |
| `--log-format`                | `json`           | `json` or `text`                                                                   |
| `--prune-interval`            | `24h`            | Database pruning frequency                                                         |
| `--optimize-interval`         | `24h`            | SQLite query-planner optimization frequency                                        |
| `--incident-retention`        | `720h`           | Incident and terminal notification retention                                       |

Flags can also be configured through `WARDEN__<FLAG_NAME>` environment variables, replacing hyphens with underscores. For example, `WARDEN__SNITCH_SECRET` and `WARDEN__OPTIMIZE_INTERVAL`.

Listener addresses are parsed as TCP addresses, including when an explicit administrative URL is supplied. Blank addresses and the ambiguous wildcard `:0` are rejected; use an explicit IP such as `127.0.0.1:0` or `[::]:0` for an automatically allocated port.

The shared `delivery` section accepts `retry-initial-delay` (default `10s`) and `retry-max-delay` (default `5m`) in YAML. Omitted or zero values use the defaults. Effective delays must be positive whole milliseconds, with maximum at least initial. Equal values give a constant pause. Enforcement backs off per destination; notification retries retain their own persisted state. Changing settings requires a restart and affects future calculated delays, not already persisted deadlines. The shared `max-attempts` default is 3; individual destinations can override it.

The two maintenance intervals must be between `5m` and `8760h`. Intervals determine how frequently maintenance runs, **not** how long records are retained. `--incident-retention` (`WARDEN__INCIDENT_RETENTION`) accepts `24h` through `8760h` and defaults to `720h` (30 days). It controls incident history and completed or exhausted notification deliveries, measured from incident recording or delivery completion respectively. Pending notification deliveries are preserved. Counting observations retain at least 24 hours or the longest detection window, whichever is longer. Remove any old `incident-retention` YAML key; it is no longer supported. Lowering the retention can permanently delete history during startup pruning or subsequent maintenance.

Historical decision revisions, superseded delivery groups (including attempts and retries), and source-change entries also use `--incident-retention`. Active decisions and unacknowledged releases (including exhausted releases) remain protected. Fully released, acknowledged decisions are removed only after their audit history has aged out and no retained observations, incidents, notifications or expiry subscriptions reference them. A later ban of a pruned IP creates a new decision ID and starts at revision 1. Recent delivery attempts, acknowledgements and explicit retries extend retention. Scoped counting cutoffs are removed only when no retained observation predates them.

Administrative CLI commands (`ban`, `unban`, `list-active`, `inspect`, and `maintenance` subcommands) also accept `--request-timeout` (default `10s`), `--maintenance-timeout` (default `35s`), and `--max-response-bytes` (default `1048576`). These flags configure only the outgoing administrative HTTP client, not Warden's server request limits or outbound webhook destinations. Their corresponding environment variables are `WARDEN__REQUEST_TIMEOUT`, `WARDEN__MAINTENANCE_TIMEOUT`, and `WARDEN__MAX_RESPONSE_BYTES`. Both timeouts must be positive; the response limit must also be less than `MaxInt64`.

Consult `warden serve --help` for the definitive list of supported flags for your installed release.

## Protected addresses

`protected-ips` is an optional top-level YAML setting:

```yaml
protected-ips:
  - 192.0.2.10
  - 198.51.100.0/24
  - 2001:db8:1234::/48
```

Protected addresses are matched after canonicalization, including IPv4-mapped IPv6. Matching events from protected addresses are excluded from ban rules. If no monitoring-only rule matches, they are not persisted and produce a `protected` debug outcome. Monitoring-only rules may still record incidents; those observations remain ineligible for future bans even if protection is removed. HTTP ingestion metrics still count successfully processed events. Existing failure observations are not deleted when protection is enabled; they age out under the usual window and retention policies. Manual bans return HTTP 409. Invalid IPs/CIDRs fail startup. Protection does not silently release existing bans: release affected active bans and reconcile their deliveries before adding protection. Unban operations are never blocked by the protected-address policy.

## Observe-only mode

Enable the runtime mode using the serve flag or its environment variable:

```sh
warden serve --observe-only
```

```sh
WARDEN__OBSERVE_ONLY=true warden serve
```

In Kubernetes, set `WARDEN__OBSERVE_ONLY` to `"true"` in the Warden container environment. The mode defaults to off; restart Warden with the flag omitted and the environment variable unset (or use `--observe-only=false`) to resume enforcement. `observe-only` is a runtime flag, not a YAML key.

Observe-only mode allows Warden to evaluate all configured detection rules without creating ban sources, enforcement decisions, or delivery jobs. Manual bans are rejected with HTTP 409. Ban actions still require explicit configured destination references. Enforcement credentials are not resolved and enforcement providers are not constructed in observe-only mode. Notifications remain enabled and their credentials are resolved. Warden refuses to start in this mode if the database contains active bans or destination-owned work, including exhausted releases. Reconcile and release those first, or use an isolated database for rule tuning.

Each threshold crossing (and every matching event for threshold-one rules) records the hypothetical automatic ban in incident history. Later events above threshold may qualify for renewal without producing another incident. These records are never replayed as enforcement jobs. Incident history uses `--incident-retention` (default `720h`, range `24h`–`8760h`). Recent failure counts themselves remain in the sliding detection window, so a fresh event after switching back can trigger a real ban. The authenticated `GET /incidents` endpoint exposes the recorded outcomes through `observeOnly`, `banUntil` and `effectiveBanUntil`.
