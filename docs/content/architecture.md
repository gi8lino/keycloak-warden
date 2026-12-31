# Architecture

Warden has a small pipeline: **event ingestion → detection → durable enforcement and incident notifications → independent delivery**.

```mermaid
flowchart TD
    A["Keycloak user or admin event"]
    B["Snitch event listener"]
    C["Warden /events"]
    D["SQLite decisions and sources"]
    H["SQLite incidents"]
    E["Delivery worker"]
    F["Cloudflare zone(s)"]
    G["Enforcement HTTP webhook(s)"]
    N["Notification queue"]
    W["Notification worker"]
    S["Slack / Teams / webhooks"]

    A --> B
    B -->|"Signed HTTP request"| C
    C -->|"Evaluate rules and reconcile ban"| D
    C -->|"Record named threshold hits"| H
    D --> E
    E --> F
    E --> G
    H --> N
    N --> W
    W --> S

```

## Ingestion and detection

Snitch snapshots native user and opt-in administrative event metadata and submits it after the Keycloak transaction commits. Warden authenticates the request and validates the versioned event contract. Both event categories use schema version 2.

At startup, [built-in rules](builtin-rules.md) are resolved from embedded YAML definitions and explicit overrides. Only enabled, validated rules reach ingestion, regardless of whether they are built-in or custom.

Ingestion selects matching rules, deduplicates the observation, counts each rule's aggregation key within its receive-time window and records named threshold hits. Ban rules request an IP block through `bans`; overlapping rules reconcile the longest qualifying duration for each selected destination. Observation, incident, notification admission and decision writes commit together. Incidents reference an existing effective decision even if it did not change.

| Package                     | Responsibility                                                                        |
| --------------------------- | ------------------------------------------------------------------------------------- |
| `application/events`        | Validate and canonicalize typed event envelopes                                       |
| `application/detection`     | Rule matching, aggregation criteria and threshold crossings                           |
| `application/ingestion`     | Atomic observation, rule evaluation, ban and incident coordination                    |
| `application/bans`          | Source admission and effective desired state                                          |
| `sqlite`                    | Transactional observation counts, incident storage and decision persistence           |
| `application/enforcement`   | Desired-state delivery and retry lifecycle                                            |
| `application/notifications` | Incident delivery, independent retry policy and worker lifecycle                      |
| `application/overview`      | Read-only administrative projections                                                  |
| `bootstrap`                 | Construct typed providers from the destination catalog and validate startup admission |
| `command/serve`             | Compose services and own database, worker and listener lifecycles                     |

Incident records are independent of ban revisions and are available through the administrative API. Notification jobs are inserted atomically with incidents and carry immutable snapshots. The enforcement queue handles ban and release reconciliation only. A separate worker handles notification jobs; it never calls ban providers.

## Desired versus delivered state

An append-only source mutation journal records persisted additions, changes and removals independently of decision revisions; source-only edits do not trigger outbound reconciliation. These records start with the source journal migration and are bounded on individual inspection.

The aggregate decision summarizes the IP; each destination has its own desired revision, state and expiry. A decision's `state` is either `banned` or `unbanned`. This is **Warden's desired state**, not proof that an external system has already applied it. Each destination acknowledges revisions independently, and unsuccessful deliveries are retried.

SQLite stores these values in the constrained `decisions.state` column.

Automatic expiry or a manual unban changes the desired state to `unbanned`. A manual ban and an automatic ban are independent sources for each destination; releasing an IP removes the active reasons for blocking it.

Maintenance computes the observation retention cutoff from the longest configured detection window (at least 24 hours) and supplies that cutoff directly to SQLite. Incident retention is independent. Destination identity fingerprints are persisted to protect existing enforcement obligations from reassignment.

The administrative API, `list-active`, and `inspect` return the same record shape: `decision`, `sources`, and `deliveries`. `sources` describes the independent currently active automatic or manual reasons for a block, while `deliveries` contains the desired state, expiry, desired revision and acknowledged revision for each destination. A released decision retains its historical identity and delivery acknowledgements, but has no active sources.

A webhook receives only the desired decision (`id`, `revision`, `ipAddress`, `state`, and `expiresAt`). Failure observations are retained internally for detection and replay protection, not exported as part of the decision.

## Two listeners

The application listener serves `POST /events` and, when an admin token is configured, authenticated `/bans` routes. The independent management listener serves `/healthz`, `/readyz`, and optionally `/metrics`.

`--route-prefix` applies to the application routes. Management paths stay at their root paths.

See [API](api.md) for the endpoints and [Operations](operations.md) for maintenance and readiness behavior.

## Ban reconciliation ownership

The `bans` application package evaluates source extension and effective decision revisions. SQLite exposes transactional read/write primitives and synchronizes persisted delivery rows without interpreting ban policy.

## Worker observability

The background workers run independently: the enforcement worker handles ban expiry, destination delivery and retries, the maintenance worker handles scheduled database pruning and optimization, and the optional notification worker handles incident delivery. All three runners expose concurrency-safe `Snapshot()` methods. The maintenance snapshot also backs `GET /system`; enforcement queue statistics and deadlines remain in SQLite, not in the runner. The authenticated `GET /system` endpoint combines these snapshots with persisted queue counts and deadlines.

```mermaid
flowchart TD
    UI["Authenticated GET /system"] --> S["Worker status service"]
    S --> A["Enforcement runner"]
    S --> N["Notification runner"]
    S --> DBN["SQLite notification counts and deadline"]
    S --> M["Maintenance runner"]
    S --> DB["SQLite queue statistics and deadline"]
```

## Delivery retry backoff

The `enforcement` package calculates the capped exponential retry delay (default 10 seconds up to 5 minutes, configurable under `delivery` with `retry-initial-delay` and `retry-max-delay`) using the destination's last persisted delay. SQLite only loads the previous delay and atomically stores the calculated pause and retry deadline along with the attempt result.

## Expiry and release workflows

`bans` orchestrates manual releases and source expiry using atomic `TransactDecision` callbacks. The application clears sources, advances the observation generation, computes effective decisions and enqueues delivery revisions; SQLite provides only the corresponding persistence primitives. The enforcement worker delegates expiry to `bans.ExpiryService`.

## Policy and persistence boundaries

At startup, SQLite reports the destinations that still own bans or unacknowledged revisions; `enforcement.ValidateTargets` decides whether the configured target set is safe. The application owns the delivery attempt-limit decision (`enforcement.AttemptLimit.AfterFailure`), while SQLite counts recorded attempts and applies status updates transactionally. Startup binds enforcement and notification identities and reconciles enforcement attempt budgets in one transaction, after application admission checks. The administrative history API returns bounded, numbered-page snapshots using SQLite LIMIT/OFFSET; all attempts remain durably stored, including successful responses that arrive after a newer revision supersedes an in-flight attempt. Such stale completions never advance current acknowledgements or backoff state.

## Decision revision audit trail

Warden appends an immutable revision snapshot whenever the effective desired decision changes. The journal captures the commit time, workflow cause, requested state, expiry, and active source reasons. This write shares the original decision transaction, so an unsuccessful transaction cannot leave behind a misleading history entry. The journal is available from the initial schema.

The authenticated `/decisions/history` query reads this journal. `/deliveries` instead reads the current revision from existing delivery tables, including release attempts.

Both delivery workflows use the shared destination catalog and `delivery` retry defaults and use `internal/retry` for capped exponential backoff. The generic webhook provider renders typed payloads and delegates single-attempt HTTP delivery to Notifykit's `SendBody` API. Warden supplies the HTTP client, request and response limits, URL policy and destination identity; its own workers remain responsible for persistent retries. The provider is unaware of ban or incident semantics. Manual ban, manual release and opt-in timed expiry notifications share the occurrence queue with incidents and commit atomically with the action. Expiry subscriptions are durable per IP and enforcement destination, with recipient identity protected until consumption. Notification history and explicit retries are independently persisted; operator retries never reset lifetime attempt numbering.

## Provider boundaries

Strict YAML decoding loads named `cloudflare` and `webhook` definitions into their provider-specific Go configuration types. The config package converts these typed groups into one validated `internal/destinations` catalog. The catalog validates unique names, role references and attempt limits without resolving credentials; its metadata also supplies administrative destination discovery. Providers own their configuration validation, credential resolution, payload construction and identity calculation. Bootstrap constructs each definition through the small `destinations.Definition` interface, checks exclusive external resource ownership and binds the existing enforcement or notification provider interface. Observe-only mode skips enforcement construction but still validates its configuration. Persisted destination names and identity fingerprints remain unchanged. Adding a provider requires its implementation and an explicit typed group binding, not a new worker, database schema or API contract.

## Managing Keycloak bans

Use the decision ID to link revisions, incidents and deliveries. Once cleanup removes a resolved decision, a later ban on the same IP gets a new ID.

| Question                          | Where to look                                                                          |
| --------------------------------- | -------------------------------------------------------------------------------------- |
| Why was this IP banned?           | Active manual and automatic sources, retained source changes and linked incidents      |
| Is the IP still banned?           | The current decision state and expiry time                                             |
| Did a firewall accept the change? | The latest delivery revision for that destination and its acknowledgement              |
| What did Keycloak report?         | The triggering incident, including the rule, grouping key, count, threshold and window |
| Who received a notification?      | Notification deliveries, attempts and explicit retries                                 |

Snitch supplies the realm, client, user ID and IP for user events. Administrative events also distinguish the actor's realm from the target realm. Warden retains this context on incidents. A shared IP can represent multiple identities. An IP ban does not disable any Keycloak account.

Warden searches retained records in SQLite before it paginates the results. After cleanup removes an incident, its details are unavailable. Looking up another incident by IP could show a different user's activity.

Notification deliveries store the decision ID, incident ID, IP address and occurrence time at enqueue. Activity reads these fields independently of the webhook payload.

Ban, incident, delivery, notification and activity readers validate their own queries. The overview package connects the readers to one store. Shared pagination lives in query. The system package collects worker snapshots.
