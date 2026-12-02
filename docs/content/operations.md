# Operations

## Health and readiness

The management listener defaults to `127.0.0.1:8081`:

| Endpoint       | Purpose                                           |
| -------------- | ------------------------------------------------- |
| `GET /healthz` | Process liveness                                  |
| `GET /readyz`  | SQLite readiness and configured delivery workers  |
| `GET /metrics` | Prometheus metrics; exposed only with `--metrics` |

The management listener is independent of the optional application `--route-prefix`.

Warden reports successful delivery only after a destination acknowledges a decision revision. Look for `delivery_completed`, `delivery_failed`, and the destination name in logs.

## Diagnostic logging

Normal operation logs effective automatic ban updates and destination acknowledgements at INFO.
A committed expiry that releases the last active source emits `ban_expired` at INFO.
Unexpected authenticated event-contract failures and retryable delivery failures use WARN.
With `--debug`, Warden also explains why an event was ignored, identified as a duplicate,
remained below the detection threshold, or left a decision unchanged. DEBUG logs do not
repeat ordinary successful event processing or delivery starts. HTTP access logs remain
independently controlled by `--access-log`.

Notification deliveries use `notification_completed`, `notification_failed` and `notification_queue_error` log events. Failures do not stop enforcement or make an otherwise running worker unready. Exhausted notification jobs remain terminal until explicitly retried and are retained until their completion passes the incident retention cutoff. Use `/notifications` for incident delivery history and `/notifications/{id}/attempts` for recorded sends. `/deliveries` remains enforcement-only.

## Worker status

`GET /workers` is available on the **authenticated application listener** when an administrator token is configured; it is not exposed by the management listener. It reports the status of the background workers:

- **Enforcement:** `idle`, `processing`, or `stopped`; start time; unexpired ban IP count; `pending`, `retrying`, and `exhausted` counts for each destination's **current** decision revision; the next persisted expiry/delivery deadline; and the most recent completed delivery attempt. The last attempt can predate the current process because it is read from SQLite.
- **Notifications:** optional runtime state, retained pending/retrying/exhausted/delivered counts, the next eligible retry deadline and latest recorded attempt.
- **Maintenance:** worker state and start time, configured prune/optimize intervals, and each operation's latest attempt, success, and error information. Manual and scheduled work share the existing maintenance runner.

Example:

```sh
curl -fsS -H "Authorization: Bearer $WARDEN_ADMIN_TOKEN" \
  http://127.0.0.1:8080/workers
```

The endpoint is observational only. A healthy worker can coexist with exhausted delivery revisions: `exhausted` means that destination has not acknowledged the current revision, and an exhausted unban may leave a remote block in place. Queue counts and the deadline are snapshots, not an atomic view of concurrent changes.

## SQLite maintenance

Warden runs SQLite `PRAGMA optimize` when opening its database and periodically afterward. It also prunes expired observations, incidents and terminal notification deliveries. The two schedules are independent:

```sh
warden serve \
  --config=warden.yaml \
  --prune-interval=24h \
  --optimize-interval=24h \
  --incident-retention=720h
```

The corresponding environment variables are `WARDEN__PRUNE_INTERVAL`, `WARDEN__OPTIMIZE_INTERVAL`, and `WARDEN__INCIDENT_RETENTION`. Both maintenance intervals default to `24h` and must be between `5m` and `8760h`. Incident retention must be between `24h` and `8760h`.

Pruning runs at startup and then on schedule. Counting observations are retained for at least 24 hours or the longest configured detection window, whichever is longer. Incidents, including hypothetical bans, use `--incident-retention` (default 30 days). Completed and exhausted notifications use the same retention from delivery completion. Pending notifications are not pruned. Reducing retention can permanently delete history on startup; back up the database first if that history is needed. Records can remain until the next successful prune. The maintenance status API reports effective incident and observation retention. Optimization does **not** run a full `VACUUM`. New databases use incremental auto-vacuum; each optimize operation reclaims up to 4096 free pages (16 MiB at the default 4 KiB page size), then requests a passive WAL checkpoint. Readers can delay physical file truncation. Existing databases retain their current vacuum mode.

Historical decision revisions, superseded delivery groups (including attempts and retries), and source-change entries also use `--incident-retention`. Active decisions and unacknowledged releases (including exhausted releases) remain protected. Fully released, acknowledged decisions are removed only after their audit history has aged out and no retained observations, incidents, notifications or expiry subscriptions reference them. A later ban of a pruned IP creates a new decision ID and starts at revision 1. Recent delivery attempts, acknowledgements and explicit retries extend retention. Scoped counting cutoffs are removed only when no retained observation predates them.

Manual maintenance is available through the authenticated application API (`GET /maintenance`, `POST /maintenance/prune`, and `POST /maintenance/optimize`). Scheduled tasks continue unchanged, and operations are serialized to avoid overlapping housekeeping. These actions apply the same retention and incremental compaction policy as scheduled operations.

## Migration baselines

To consolidate SQLite migrations:

```sh
make merge-migrations
# Review the generated file under build/migrations/
make cleanup-migrations
make test
```

The first target generates and validates a candidate baseline without modifying source migrations. The cleanup target replaces old migration files after validation. Existing databases already at the consolidated version can adopt the baseline; **partially migrated databases must first be upgraded using the older migration set**.

Back up persistent databases before replacing migration files and keep the previous migrations available through Git history.

The Go migration tests discover the embedded migration versions and any `*_baseline.sql` automatically. `make verify` includes the Python consolidation regression tests; the application schema tests do not depend on historical migration filenames.

## Logs and investigation

Enable request logs with `--access-log` and additional diagnostics with `--debug`. Choose `--log-format=json` (default) or `--log-format=text`. Inspect a decision and its destination acknowledgements with:

```sh
warden inspect DECISION_ID --admin-token="$WARDEN_ADMIN_TOKEN" -o json
```

The `inspect` and `list-active` commands use the authenticated application API and require a running Warden instance. Direct SQLite reads are not supported by administrative CLI commands.

See [Architecture](architecture.md) for why a `banned` decision does not automatically prove Cloudflare has applied the block.

The `warden_snitch_events_total` counter is labeled by `realm`, `event_kind` (`user` or `admin`) and `event_type` (the native user event name, empty for administrative events). Named rule threshold hits use `warden_incidents_total{rule="..."}`.

Notification HTTP attempts and latency are exposed independently as `warden_notification_attempts_total{destination,outcome}` and `warden_notification_duration_seconds{destination}`. Explicit retries preserve attempt history and require the same destination identity; see [API](api.md).

### Reclaim disk space on an existing database

Logical pruning works without a schema reset. Existing databases created with `auto_vacuum=NONE` reuse free pages but do not shrink automatically. To enable incremental vacuum, stop Warden completely (including any other process accessing the database), make a verified backup, and run the following with a recent SQLite CLI on the database volume. Ensure sufficient temporary disk space for the one-time rebuild.

```sh
sqlite3 /data/warden.db 'PRAGMA journal_mode=DELETE; PRAGMA auto_vacuum=INCREMENTAL; VACUUM; PRAGMA auto_vacuum; PRAGMA integrity_check;'
```

Confirm the journal mode is `delete`, vacuum mode is `2` and integrity check returns `ok` before restarting. Warden restores WAL mode when it opens the database. Do not remove the ownership lock file or run the offline rebuild against a live instance.

Successful prune logs include `deleted_rows` with per-table counts, including cascade deletions. Obsolete backoff entries without outstanding delivery work are removed by pruning. At startup, retired destination identities are removed only when no retained delivery or source records require them; identities still referenced by history are reconsidered on subsequent starts.
