# HTTP API

The application listener handles Snitch event ingestion and authenticated administrative operations. Health and metrics are exposed separately on the management listener.

## Event ingestion

`POST /events` accepts JSON event envelopes sent by Keycloak Snitch. Requests must carry the valid HMAC signature derived from the shared Snitch secret. Use the [Snitch integration](https://github.com/gi8lino/keycloak-snitch) rather than constructing unsigned requests manually.

Request bodies are limited to **64 KiB**. Larger requests are rejected with HTTP `413 Request Entity Too Large`.

A successfully processed event returns HTTP `204 No Content`. An event is not necessarily a new ban: the configured detection threshold decides when a new desired state is recorded.

The envelope requires `schemaVersion: 2`, `id`, `source: "keycloak"`, `kind` and `timestamp`, plus exactly one non-null event object matching the kind. Unknown fields are rejected. User events carry their native type in `user.type`; administrative events carry operation and resource metadata in `admin`, with the administrator identity in `admin.actor`. The actor may be null. Representations and arbitrary event details are not accepted.

### User event

```json
{
  "schemaVersion": 2,
  "id": "bb685023-a081-4423-be47-0d40fe4aa59c",
  "source": "keycloak",
  "kind": "user",
  "timestamp": "2026-11-05T14:30:00Z",
  "user": {
    "type": "LOGIN_ERROR",
    "realmId": "example",
    "clientId": "application",
    "userId": null,
    "ipAddress": "203.0.113.42",
    "error": "invalid_user_credentials"
  }
}
```

### Administrative event

```json
{
  "schemaVersion": 2,
  "id": "ea9fc922-39e3-48d5-8d80-ef3aa801c36f",
  "source": "keycloak",
  "kind": "admin",
  "timestamp": "2026-11-05T14:35:00Z",
  "admin": {
    "realmId": "example",
    "operationType": "CREATE",
    "resourceType": "REALM_ROLE_MAPPING",
    "resourcePath": "users/example-user/role-mappings/realm",
    "actor": {
      "realmId": "master",
      "clientId": "admin-client-id",
      "userId": "administrator-id",
      "ipAddress": "203.0.113.42"
    },
    "error": null
  }
}
```

`admin.realmId` identifies the affected realm; `admin.actor.realmId` identifies the authentication realm. Admin client IDs are native Keycloak identifiers.

## Administrative endpoints

When `--admin-token` is set, Warden registers these authenticated routes:

| Method | Route                | Description                                                       |
| ------ | -------------------- | ----------------------------------------------------------------- |
| `POST` | `/bans`              | Create or extend a manual ban                                     |
| `GET`  | `/bans`              | List current active bans                                          |
| `GET`  | `/bans/{id}`         | Inspect one decision and its sources                              |
| `POST` | `/bans/{id}/release` | Clear all or selected active ban sources                          |
| `GET`  | `/destinations`      | Read safe configured destination names, roles and manual defaults |

Requests require `Authorization: Bearer <admin-token>` with the exact configured token. An empty admin token **disables** the routes; it does not make them public. No minimum token length is enforced; generate the server token with `openssl rand -hex 32` and reuse it in all authorized clients. See [credential lengths and generation](configuration.md#credential-lengths-and-generation).

`POST /bans` accepts JSON request bodies up to **16 KiB**. Larger requests are rejected with HTTP `413 Request Entity Too Large`.

For a manual ban, send a JSON object such as:

```json
{
  "ipAddress": "203.0.113.10",
  "duration": "1h",
  "reason": "Investigation"
}
```

The API responds with a ban record containing three sections: `decision` (desired state), `sources` (currently active automatic and manual reasons), and `deliveries` (acknowledged revisions per destination). Individual decision reads additionally return an unpaged `currentDeliveries` list for all current-revision destinations (distinct from paginated history), up to 50 newest `sourceChanges` (source additions, edits, and removals persisted since the source journal migration) and a bounded `deliveryHistory` page with per-revision statuses and completed attempts. The `inspect` CLI presents this history under `deliveries`. Decisions use `"state":"banned"` or `"state":"unbanned"`.

For example, an active manual ban that has been acknowledged by a webhook might look like:

```json
{
  "decision": {
    "id": "018f1234-5678-7000-8000-000000000001",
    "revision": 4,
    "ipAddress": "203.0.113.10",
    "state": "banned",
    "expiresAt": "2026-11-10T22:33:04Z"
  },
  "sources": [
    {
      "kind": "manual",
      "destination": "receiver",
      "expiresAt": "2026-11-10T22:33:04Z",
      "reason": "Investigation"
    }
  ],
  "deliveries": [
    {
      "destination": "receiver",
      "desiredRevision": 4,
      "state": "banned",
      "expiresAt": "2026-11-10T22:33:04Z",
      "acknowledgedRevision": 4
    }
  ]
}
```

`GET /bans?page=1` lists active decisions by default. Follow `nextPage` until it is absent or zero. `GET /bans/{id}` reads current details. Use `GET /bans/{id}/deliveries?history-page=1` to inspect delivery attempts. Set `history-through-revision` to the starting decision revision when paging through older attempts.

## Decision revision journal and current deliveries

Use `GET /bans?state=overview&page=1` to include events without a retained ban. Use `state=recorded` for those events alone. Each row has a `decision.id` or a `recordedId`. Pass that ID to `GET /reviews/{id}?page=1` for the ban or recorded event and a timeline of related changes, delivery attempts and notifications. Follow `timeline.nextPage` for older events. Warden links events by ID even when several records share an IP.

The effective decision revision journal records only revisions that change the desired decision. Source edits that leave the effective state and expiry unchanged are audited separately in `sourceChanges` on `GET /bans/{id}` without creating a delivery revision. Older source changes from before the journal migration cannot be reconstructed. The journal records source type and values, not a per-human actor identity (Warden uses a shared admin token).

Use these authenticated endpoints to compare revisions and current deliveries.

- `GET /decisions/history` lists **committed effective decision changes** (including extensions and releases), newest first. Each entry includes the stable decision ID, canonical IP, revision, desired state, expiry, UTC commit timestamp, cause (`automatic`, `manual`, `release`, `expiry`, or `reconciled`), and the active source snapshot (kind, reason, expiry) evaluated for that revision. Use `page=2`, `through-sequence=<first response throughSequence>` to pin subsequent pages against new inserts, `ip=203.0.113.42` (exact canonical IP), and `state=banned|unbanned` to filter.
- `GET /deliveries` lists **only the current revision** for each persisted decision/destination, including released decisions whose unban delivery has not been acknowledged. Each row includes desired and acknowledged revision, state, status, attempt count, optional latest provider error and retry time. Use `page=2`, `status=pending|retrying|delivered|exhausted`, and `destination=edge` to filter.

Both lists return up to 20 entries in `items`, the current `page` and an optional `nextPage`. Duplicate or invalid filters return HTTP 400. New writes can move rows between pages. Use `through-sequence` to keep the revision journal stable while paging.

Warden commits the revision with the state change. A delivery marked `delivered` means the destination accepted the update. If a release reaches `exhausted`, the destination may still block the IP.

## Worker status

Call `GET /system` on the application listener with the administrator token, or use `Client.SystemStatus(ctx)` in Go. The response has three fields.

- `workers` reports worker state, enforcement and notification counts, deadlines and recent attempts.
- `maintenance` reports cleanup and optimization schedules, attempts and results.
- `destinations` reports enforcement progress for each destination.

Warden reads runtime state and database counts separately. A delivery can finish between those reads.

## Go administration client

The public [`pkg/client`](https://github.com/gi8lino/keycloak-warden/tree/main/pkg/client) package validates its administrative API URL before sending requests. By default, it requires HTTPS for non-loopback hosts; plain HTTP is accepted for `localhost`, `127.0.0.1`, and `::1`.

For a restricted Kubernetes ClusterIP Service, callers can explicitly opt in to plain HTTP:

```go
api, err := client.New(
    "http://keycloak-warden.keycloak.svc.cluster.local:8080",
    adminToken,
    client.WithAllowInsecureHTTP(),
)
```

The same option is accepted by URL validation: `client.ValidateURL(address, client.WithAllowInsecureHTTP())`. Calls without the option retain the existing HTTPS requirement. Unsupported schemes, URL credentials, query strings, fragments, and malformed application prefixes are always rejected.

**Security:** HTTP does not encrypt the administrator bearer token in transit. Restrict access to Warden's application Service using Kubernetes network policies or equivalent controls. The opt-in affects **only the Go client**, not the Warden server, administrative CLI commands, outgoing webhook targets, TLS certificate verification, or redirect handling.

## Enforcement webhook delivery

Configured `destinations.webhook` targets receive a JSON representation of the desired decision, including its stable ID, revision, IP address, state, and expiry. A target with `body-template` renders a custom JSON body using those fields.

Webhook responses in the `2xx` range acknowledge a delivery by default. Individual targets may optionally configure a `response` rule for allowed HTTP status codes and plain-text or JSON body matching (including nested JSON error extraction). A rejected response is retried; a successful webhook response means the **receiver accepted the notification**, not necessarily that an external firewall has already reconciled the state. See [Configuration](configuration.md) for response rules.

## Route prefix

With `--route-prefix=/warden`, the application routes become `/warden/events` and `/warden/bans`. Management paths remain `/healthz`, `/readyz`, and `/metrics` without that prefix.

Use [CLI](cli.md) for supported manual operations and [Configuration](configuration.md) for authentication and destination setup.

## Database maintenance

Authenticated administrator requests (the same bearer token as `/bans`) can inspect and trigger housekeeping:

- `GET /system` — worker lifecycle (`state`, `startedAt`) and in-process pruning/optimization task status, including last attempts and results, configured intervals (`pruneInterval`, `optimizeInterval`), and effective retention (`observationRetention`, `incidentRetention`) as Go duration strings.
- `POST /maintenance/prune` — remove expired observations, incidents, terminal notifications, historical audit records and eligible fully resolved decisions using Warden's retention settings.
- `POST /maintenance/optimize` — invoke SQLite `PRAGMA optimize` and bounded incremental vacuum on supported databases (not a full `VACUUM`).

Manual operations run synchronously, return updated status, and are serialized with scheduled maintenance. A concurrent request returns `409 Conflict`; failures return a safe error response. Active bans, unacknowledged releases, pending notifications and live observations are preserved. Old fully resolved decisions may be removed, after which their old IDs return HTTP 404. No request bodies or arbitrary SQL are accepted.

Example:

```sh
curl -fsS -H "Authorization: Bearer $WARDEN_ADMIN_TOKEN" http://127.0.0.1:8080/system
curl -fsS -X POST -H "Authorization: Bearer $WARDEN_ADMIN_TOKEN" http://127.0.0.1:8080/maintenance/prune
```

With a route prefix, these routes are prefixed like `/bans`; the management listener remains separate.

## Delivery health, explicit retries, and decision timelines

These authenticated application endpoints use the existing admin bearer token and route prefix:

| Method | Path                         | Purpose                                                                                            |
| ------ | ---------------------------- | -------------------------------------------------------------------------------------------------- |
| GET    | `/deliveries/health`         | Aggregate current-revision status counts per destination, including failed and exhausted releases. |
| POST   | `/deliveries/retry`          | Requeue one exhausted current-revision delivery.                                                   |
| GET    | `/bans/{id}/activity?page=1` | Paginated newest-first source, revision, delivery attempt and retry activity.                      |

A retry request contains `decisionId`, positive `revision`, `destination`, and nonblank `actor` (at most 512 bytes):

```json
{
  "decisionId": "018f1234-5678-7000-8000-000000000001",
  "revision": 4,
  "destination": "receiver",
  "actor": "operator"
}
```

HTTP 202 with `{"queued":true}` acknowledges queue admission, not delivery success. HTTP 409 rejects stale revisions, already queued or delivered work, expired bans, or unavailable destinations. The request, identity, and number of previously completed attempts are stored atomically with queue admission. The configured attempt budget starts again, but attempt numbers and previous errors are never erased. Shared destination backoff remains in force. A shared admin token cannot authenticate individual human identities; the direct API caller asserts `actor`, whereas WebUI supplies its authenticated account name server-side.

Health is based on current persisted delivery status, not a provider connectivity probe. It includes destinations with recorded current history, even for released decisions. Failed unbans are retrying or exhausted current releases; exhausted unbans are a subset. Timeline pages contain up to 20 records and reflect live data (new inserts can shift pages). The timeline reports recorded timestamps, causes, source edits, delivery attempts and explicit retries. Scheduled expiry is not proof of release.

## Detection incidents

`GET /incidents` returns named rule threshold hits in descending UUIDv7 order, with `items` and optional `nextBeforeId`. Pass that UUIDv7 string cursor as `before-id` to retrieve the next page; optional `rule` and `kind` filters must remain the same across pages. It requires the administrative bearer token and uses the application route prefix. Each item includes the incident ID, rule name, triggering event identity and metadata (`eventKind` is `user` or `admin`; `eventType` is present only for user events), producer and processing timestamps, count, threshold, aggregation context (`groupBy`, `groupKey`, `identityRealm`, `distinct`, `window`), optional `banUntil`, `banDestinations` and longest requested `effectiveBanUntil`, optional resulting decision ID/revision, and `observeOnly`. The expiry is the requested rule expiry, not an external delivery acknowledgement. This endpoint is not a complete administrative audit log: only qualifying named rules record incidents. Incidents expire under the independent `--incident-retention` policy.

## Incident notifications

Notification webhooks in `destinations.webhook` receive an immutable envelope containing `id`, `kind`, `at` and either `incident` (the incident item returned by `/incidents`) or `manual` (decision, destinations, and for manual bans, reason and requestedUntil), or `expiry` (resulting aggregate decision and expired enforcement destinations). Kinds are `incident`, `manual-ban`, `manual-release`, and `ban-expired`. Expiry reports a committed timed release, not external acknowledgement; the aggregate decision may still be banned at other destinations. All webhooks support optional templates, including the supplied Slack and Teams examples. Notification delivery does not change the enforcement API, delivery history or acknowledgement semantics.

### Notification delivery administration

These endpoints use the authenticated application listener and its route prefix:

| Method | Path                                                            | Purpose                                                      |
| ------ | --------------------------------------------------------------- | ------------------------------------------------------------ |
| GET    | `/notifications?before-id=018f1234-5678-7000-8000-000000000042` | List retained occurrence deliveries, newest first.           |
| GET    | `/notifications/{id}/attempts?before-number=10`                 | List recorded send attempts, newest first.                   |
| POST   | `/notifications/{id}/retry`                                     | Requeue one exhausted delivery using a fresh attempt budget. |

Each list returns up to 20 `items`; omit the cursor for the first page, then use the UUIDv7 string `nextBeforeId` or the integer `nextBeforeNumber` if present. The delivery list includes destination, occurrence ID (`occurrenceId`), kind, lifetime attempt count, status, latest error and scheduling timestamps. Completed attempts are recorded durably. An existing delivery without completed sends returns an empty list. An unknown delivery ID returns HTTP 404.

Retry requires `{"actor":"operator"}` and returns HTTP 202 with `{"queued":true}`; unavailable, reassigned or non-exhausted deliveries return 409. The operator identity is asserted by the authenticated caller. The retry journal and prior attempts remain in SQLite until the retained delivery is pruned. The Go client exposes `ListNotifications`, `NotificationAttempts` and `RetryNotification`.

### Entity identifiers

Decision, incident and notification delivery IDs are canonical lowercase RFC 9562 UUIDv7 strings. Malformed decision and notification IDs or UUID cursors return HTTP 400. Missing decision and notification records return HTTP 404; existing but ineligible retries return HTTP 409. Incident and notification history use exclusive UUID cursors ordered by UUIDv7 value; notification FIFO admission uses a separate internal integer sequence. Attempt numbers, revisions and internal audit sequences remain integers. Snitch event IDs remain producer-defined.

## Manual action routing

`POST /bans` accepts optional `destinations` and `notify` arrays alongside `ipAddress`, `duration` and `reason`. Missing or null arrays inherit `manual` defaults. `POST /bans/{id}/release` accepts a JSON object with the same arrays; `{}` releases all active persisted destinations and uses default notifications. Explicit `destinations: []` is invalid; `notify: []` suppresses notifications. Unknown names, duplicate names and role mismatches are rejected. A scoped release does not clear sources or reset counting for unrelated destinations. `GET /destinations` exposes only `{items, defaults, observeOnly}`. Each item has `name`, `provider`, and `role`; credentials and templates are never returned.

## Effective configuration

`GET /configuration` requires the administrator token. It returns the active policy loaded at startup.

- `rules` lists enabled rules in evaluation order after Warden applies built-in defaults and overrides. Each entry includes event selectors, grouping, threshold, window and routing. A missing `banDuration` means the rule requests no ban.
- `destinations` has the same shape as `GET /destinations`. Check `observeOnly` before interpreting the configured ban actions.

The response excludes raw YAML, provider credentials, webhook URLs, headers and templates.

## Ban management

Use the administrator token on the application listener for these GET requests.

| Route                 | Result                                                                                    |
| --------------------- | ----------------------------------------------------------------------------------------- |
| `/bans`               | Active bans by default, with optional history and recorded events                         |
| `/bans/{id}`          | Decision, active sources, acknowledgements, enforcement status and latest linked incident |
| `/reviews/{id}`       | A ban or standalone incident and its associated timeline                                  |
| `/activity`           | Retained detection, source, decision, enforcement and notification events                 |
| `/bans/{id}/activity` | The same events scoped to one decision                                                    |
| `/system`             | Worker state, maintenance and destination health                                          |

Lists accept a positive `page` (default 1) and return `items`, `page` and an optional `nextPage`. Each page contains up to 20 rows. These are live results. Changes can move rows between requests.

Warden applies all supplied `/bans` filters before pagination. Filtering by source, destination or enforcement excludes standalone events. Expired bans include those past their deadline that await reconciliation.

| Filter        | Matches                                                                                                                                |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `state`       | `active` (default), `expired`, `released`, `all` (all decisions), `recorded` (standalone incidents) or `overview` (both).              |
| `q`           | A literal substring of the IP, source reason, linked rule, realm, client or user ID.                                                   |
| `source`      | Any retained `automatic` or `manual` source for the decision.                                                                          |
| `destination` | A current enforcement target.                                                                                                          |
| `enforcement` | The first state that applies to any current target, checked in this order. `exhausted`, `retrying`, `pending`, `delivered`, `unknown`. |

A delivered update means the destination accepted it. Search can match an older incident even when the latest incident names a different user. Several users can share an IP.

Activity entries include identifiers and length-limited descriptions. Warden omits raw notification payloads.

Directory rows include the latest linked rule and realm. Use `GET /bans/{id}` for the current sources, acknowledgements and incident context. Use `GET /reviews/{id}` for the timeline. The review returns either `ban` or `recorded` alongside `timeline`, all from one SQLite snapshot.
