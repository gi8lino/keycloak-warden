# Built-in detection rules

Warden ships a catalog of predefined detection rules embedded in its binary. Enable only the rules you need in `warden.yaml`; no external files, plugins or runtime downloads are required.

The built-in definitions live in the repository's [rules directory](https://github.com/gi8lino/keycloak-warden/tree/main/rules). Each YAML filename becomes a stable rule name with the `builtin.` prefix, for example `brute-force.yaml` becomes `builtin.brute-force`.

## Enable rules

```yaml
rules:
  builtin.brute-force:
    enabled: true
  builtin.password-spraying:
    enabled: true
  builtin.distributed-attack:
    enabled: true
  builtin.role-changes:
    enabled: false
```

All built-ins record incidents without banning addresses unless an explicit ban action selects enforcement destinations. A rule does not send notifications unless `actions.notify` selects configured destinations.

Built-ins are disabled when absent or when `enabled` is omitted or false. Custom rules remain enabled by default for compatibility with existing configurations. At least one and at most 64 enabled rules are required. Unknown built-in names and unknown YAML fields are rejected even for disabled entries; disabled rules do not contribute to runtime policy, retention or destination requirements.

## Catalog

| Rule                           | Event kind | Group by | Distinct | Threshold | Window | Default ban |
| ------------------------------ | ---------- | -------- | -------- | --------: | ------ | ----------- |
| `builtin.brute-force`          | user       | ip       | —        |         5 | 1m     | —           |
| `builtin.password-spraying`    | user       | ip       | user-id  |        10 | 5m     | —           |
| `builtin.distributed-attack`   | user       | user-id  | ip       |        10 | 5m     | —           |
| `builtin.credential-changes`   | user       | user-id  | —        |         1 | 1m     | —           |
| `builtin.client-auth-failures` | user       | ip       | —        |        20 | 5m     | —           |
| `builtin.idp-error-spike`      | user       | realm    | —        |        20 | 5m     | —           |
| `builtin.realm-source-spike`   | user       | realm    | ip       |        50 | 5m     | —           |
| `builtin.realm-account-spike`  | user       | realm    | user-id  |        25 | 5m     | —           |
| `builtin.role-changes`         | admin      | realm    | —        |         1 | 1m     | —           |
| `builtin.auth-config-changes`  | admin      | realm    | —        |         1 | 1m     | —           |
| `builtin.admin-activity-burst` | admin      | user-id  | —        |        30 | 5m     | —           |

These defaults are starting points, not universal security policies. See [Detection rules](detection-rules.md) for selector details, aggregation semantics and examples. Use the CLI to inspect the precise definitions shipped in your installed version.

## Customize defaults

```yaml
rules:
  builtin.brute-force:
    enabled: true
    aggregation:
      threshold: 10
      window: 2m
    actions:
      ban:
        duration: 30m
        destinations: [edge]
      notify: [slack-security]
  builtin.password-spraying:
    enabled: true
    actions:
      notify: [slack-security]

destinations:
  cloudflare:
    edge:
      zone-id: env:CLOUDFLARE_ZONE_ID
      api-token: env:CLOUDFLARE_API_TOKEN
  webhook:
    slack-security:
      url: env:SLACK_WEBHOOK_URL
```

The supported built-in overrides are `aggregation.threshold`, `aggregation.window`, `actions.ban`, and `actions.notify`. Omitted or null override fields inherit the bundled value. `ban` is a structured action with `duration` and `destinations`; omission disables banning for all bundled definitions. `notify: []` clears notification destinations. Explicit zero thresholds or windows are invalid, not a request to restore defaults.

Selectors, `group-by` and `distinct` are fixed for built-ins. To change matching or counting semantics, define a custom rule instead. The existing validation still applies: only IP-grouped rules can request bans, and notification references must identify configured destinations.

### Monitoring-only brute force

```yaml
rules:
  builtin.brute-force:
    enabled: true
```

### Mix built-in and custom rules

```yaml
rules:
  builtin.brute-force:
    enabled: true
  custom-login-errors:
    selector:
      kind: user
      events: [LOGIN_ERROR]
    aggregation:
      group-by: realm
      threshold: 100
      window: 5m
```

Custom rules may also use `enabled: false`. The `builtin.` prefix is reserved. Existing custom rule names and stored incident history do not change automatically; switching from a custom name to a built-in name changes the name recorded in new incidents and metrics. Existing decisions and delivery obligations remain independent of that name change.

## Discover rules locally

The following commands do not contact the Warden server or require an administrator token:

```sh
warden rules list
warden rules inspect builtin.brute-force
warden rules inspect builtin.brute-force -o json
```

Listing displays names, event kinds, thresholds, windows and default ban durations. Inspecting displays the full default definition, with readable Go duration strings. YAML is the default output; `-o json` selects JSON and `--quiet` suppresses successful output. These commands show embedded defaults, not the effective overrides of a running server.

## Configure Snitch

Enabling a Warden built-in does not configure Keycloak Snitch. Configure Snitch to emit the union of the user event types selected by enabled rules and enable admin event forwarding for administrative rules. See [Detection rules](detection-rules.md) for the required settings.

## Resolution and enforcement

```mermaid
flowchart TD
    B[Embedded rule definitions] --> R[Resolve enabled rules and overrides]
    Y[warden.yaml] --> R
    R --> V{Valid configuration?}
    V -->|No| X[Stop startup and report error]
    V -->|Yes| D[Match incoming events]
    D -->|Threshold met| A[Request a ban if eligible and configured]
    D -->|New threshold crossing| I[Record incident]
    I -->|Configured recipients| N[Queue incident notifications]
```

Warden validates enabled built-in and custom rules together at startup. A single event can trigger both branches. Later matches can extend a ban while the count stays above the threshold without creating another incident. See [Ingestion and detection](architecture.md#ingestion-and-detection) for the order of writes.

Changes to built-in defaults in future releases can affect detection policy. Review release notes before upgrading and override thresholds, windows or actions explicitly if you need to pin those settings. Use observe-only mode for testing new policies.
