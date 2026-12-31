# Command-line interface

The Warden binary provides server operation, manual ban management, decision inspection, and database maintenance.

## Commands

| Command                | Purpose                                                                                        |
| ---------------------- | ---------------------------------------------------------------------------------------------- |
| `serve`                | Start HTTP ingestion, delivery, and maintenance workers                                        |
| `ban`                  | Create or extend one or more manual bans through the application API                           |
| `unban`                | Remove active ban sources for one or more IPs through the application API                      |
| `list-active`          | List active bans through the authenticated application API                                     |
| `inspect`              | Inspect decisions, active sources, and completed delivery attempts by revision and destination |
| `rules list`           | List the embedded detection rule catalog locally                                               |
| `rules inspect`        | Show the default definition of a built-in rule locally                                         |
| `maintenance status`   | Read the latest scheduled and manual cleanup results                                           |
| `maintenance prune`    | Prune expired observations and eligible historical records                                     |
| `maintenance optimize` | Refresh SQLite query planner statistics                                                        |

## Start Warden

```sh
warden serve --config=warden.yaml --database=/data/warden.db
```

Use `warden serve --observe-only` (or `WARDEN__OBSERVE_ONLY=true`) to record hypothetical bans without invoking enforcement providers. Configured incident notifications remain active. This mode defaults to off. See [Configuration](/configuration/) for startup safety requirements.

Configure `retry-initial-delay: 10s` and `retry-max-delay: 5m` under `delivery` in YAML (defaults shown). See [Configuration](configuration.md) for validation and restart behavior.

A nonblank shared Snitch secret is required; set `WARDEN__SNITCH_SECRET` securely or pass `--snitch-secret`. Warden does not enforce a minimum length; generate a production value with `openssl rand -hex 32` (64 hexadecimal characters) and configure that same value in Snitch. See [credential lengths and generation](configuration.md#credential-lengths-and-generation).

Once flags are parsed, `serve` reports startup and runtime failures through the configured logger (`--log-format=json` by default, or `text`), without repeating the error on stderr. The CLI dispatcher handles only parsing errors, help and version output. Each subcommand reports its own execution failures; administrative and rule discovery commands use stderr, including when `--quiet` is set. Failures retain a nonzero exit status.

## Ban or unban an address

The administrative API is enabled only when the running server has a nonempty admin token. Warden does not enforce a minimum token length; generate a separate value with `openssl rand -hex 32` when configuring the server. Clients must reuse the server's exact token, not generate their own. All administrative commands (`ban`, `unban`, `list-active`, `inspect`, and `maintenance`) use that bearer token to call the application listener. No administrative CLI command opens SQLite directly.

```sh
warden ban 203.0.113.10 \
  --duration=1h \
  --reason="Suspicious login attempts" \
  --admin-token="$WARDEN_ADMIN_TOKEN"

warden unban 203.0.113.10 \
  --admin-token="$WARDEN_ADMIN_TOKEN"
```

Both commands accept multiple addresses. Manual bans default to `manual.destinations`; `--destinations edge-production,edge-staging` overrides them. Release defaults to all persisted active destinations; `--destinations edge-production` releases only that target. Both commands accept `--notify slack-security` to override `manual.notify`, or `--notify=""` to suppress occurrence notifications. All administrative commands accept `--application-url` and `--admin-token`. They also accept `--request-timeout` (default `10s`), `--maintenance-timeout` (default `35s`), and `--max-response-bytes` (default `1048576`) to bound the administrative HTTP client. Both timeouts must be positive; the response limit must also be less than `MaxInt64`. When the server is not local, set `--application-url=https://your-warden.example/warden` (with the actual base path) to reach the application API. The server must be running.

## Inspect persisted state

```sh
warden list-active --admin-token="$WARDEN_ADMIN_TOKEN" -o json
warden inspect DECISION_ID --admin-token="$WARDEN_ADMIN_TOKEN" -o json
```

Both commands call the running server. Use `--application-url` for a remote instance or a custom route prefix. Only `serve` accepts `--database`.

`list-active` follows the numbered pages of active bans and prints a list of summaries. Copy `decision.id` from a summary into `inspect` to see the current sources and delivery attempts grouped by revision and destination.

`inspect` starts on page 1. Each page contains up to 16 delivery entries, with up to 16 recent attempts per entry. Use `--history-page=2` for a specific page or `--history-all` for every page. The flags are mutually exclusive. Cleanup limits how much history remains available.

Each completed attempt shows its number, UTC time, outcome and any provider error. A retrying entry shows its next deadline. An exhausted entry has reached its attempt limit. A newer revision can supersede an unfinished delivery.

### Output

`ban` and `unban` print one confirmation per successful address. Other commands default to YAML. Use `-o json` or `-o yaml` to select the output format. Use `--quiet` (`-q`) to suppress results. Errors still go to stderr and failures return a nonzero exit code. You cannot combine `--quiet` and `--output`.

## Database maintenance

Warden automatically prunes expired login observations and periodically optimizes SQLite. To check the in-process maintenance status or trigger those same operations immediately, use:

```sh
warden maintenance status --admin-token="$WARDEN_ADMIN_TOKEN"
warden maintenance prune --admin-token="$WARDEN_ADMIN_TOKEN"
warden maintenance optimize --admin-token="$WARDEN_ADMIN_TOKEN"
```

All three commands call the running application's authenticated HTTP API; they do **not** open the SQLite database directly. `status` uses `GET /system`; `prune` and `optimize` use `POST /maintenance/prune` and `POST /maintenance/optimize` respectively. They print the updated maintenance status in the selected output format.

As with the ban commands, specify `--application-url` for remote Warden instances, e.g. `--application-url=https://warden.example/warden`. If another maintenance run is already in progress, the API returns `409 Conflict`, and the CLI reports the error.

Pruning removes expired observations, incidents, terminal notifications, historical audit records and eligible fully resolved decisions. Optimization refreshes SQLite statistics and reclaims a bounded number of free pages on incremental-vacuum databases. It does not run a full `VACUUM`.

## Discover built-in rules

```sh
warden rules list
warden rules inspect builtin.brute-force -o yaml
```

These commands read the embedded catalog without a running Warden instance or admin token. See [Built-in rules](builtin-rules.md) for configuration and overrides.

## Discover flags

```sh
warden --help
warden serve --help
warden ban --help
warden maintenance --help
warden maintenance prune --help
```

See [Configuration](configuration.md) for runtime flags and [API](api.md) for the corresponding HTTP routes.

## Retry an exhausted delivery

After fixing the destination and restarting Warden if credentials changed, use the stable decision ID, exact destination, and current revision from `inspect` or WebUI:

```sh
warden retry-delivery 018f1234-5678-7000-8000-000000000001 receiver \
  --revision 4 --actor operator
```

The command uses the same authenticated application API flags as `inspect`. The actor is asserted by the administrative CLI caller and stored with the retry audit record. A queued result is not a provider acknowledgement. Existing destination backoff is preserved.

`list-active` follows numbered pages of ban summaries. Use `inspect` to retrieve active sources and delivery attempts for a decision. The maintenance status command reads the maintenance section of `GET /system`.
