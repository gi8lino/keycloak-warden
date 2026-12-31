# Architecture

Warden records what Keycloak reported, decides which addresses to block and sends updates to each destination. SQLite holds pending work across restarts.

```mermaid
flowchart TD
    S[Snitch] -->|Signed POST /events| R[Evaluate rules]
    R -->|Threshold reached| I[Record incident]
    R -->|Enforceable IP ban| B[Reconcile ban sources]
    M[Manual ban or release] --> B
    X[Source expiry] --> B
    B -->|Changed destination| E[(SQLite enforcement queue)]
    I -->|Configured recipients| N[(SQLite notification queue)]
    M -->|Selected recipients| N
    X -->|Subscribed recipients| N
    E --> EW[Enforcement worker]
    N --> NW[Notification worker]
    EW --> F[Cloudflare or enforcement webhook]
    NW --> H[Slack, Teams or notification webhook]
```

## Ingestion and detection

Snitch snapshots native user and opt-in administrative event metadata and submits it after the Keycloak transaction commits. Warden authenticates the request and validates the versioned event contract. Both event categories use schema version 2.

At startup, Warden merges [built-in rules](builtin-rules.md) with configuration overrides and validates the enabled rules. For each incoming event, it checks for duplicates, selects matching rules and counts observations in each rule’s time window.

A threshold crossing creates an incident. A rule can request a ban when the event supplies an eligible IP and enforcement is enabled. Warden commits the observation, incidents, source changes, revisions and queued work in one transaction. A rollback leaves neither worker with a job from that transaction.

## Desired versus delivered state

An IP can have manual and automatic sources at the same time. For each destination, the longest remaining source determines when the ban ends. Removing one source can leave another in effect. Warden records source changes even when the resulting ban stays the same.

The decision summarizes the desired state for the IP. Each destination tracks its own desired revision and the latest revision it acknowledged. For example, a release can appear in Warden while a firewall still blocks the address. Check the release delivery before assuming access has been restored.

Enforcement webhooks receive `id`, `revision`, `ipAddress`, `state` and `expiresAt`. Notification webhooks receive a snapshot of the incident or administrative action. A successful notification says nothing about enforcement.

## Two listeners

The application listener serves `POST /events` and, when an admin token is configured, the authenticated [administrative API](api.md). The independent management listener serves `/healthz`, `/readyz`, and optionally `/metrics`.

`--route-prefix` applies to the application routes. Management paths stay at their root paths.

See [API](api.md) for the endpoints and [Operations](operations.md) for maintenance and readiness behavior.

## Ban reviews

The [Web UI](webui.md) reads the directory and a selected record through the authenticated application listener. The default CLI list contains active bans. The Web UI requests the overview to include events without a retained ban.

```mermaid
sequenceDiagram
    participant UI as Web UI server
    participant API as Warden API
    participant DB as SQLite
    UI->>API: GET /bans?state=overview&page=1
    API->>DB: Filter and page decisions and standalone events
    DB-->>API: Summaries and next page
    API-->>UI: Rows with decision ID or recorded event ID
    UI->>API: GET /reviews/{id}?page=1
    API->>DB: Read record and linked timeline in one snapshot
    DB-->>API: Ban or recorded event and related activity
    API-->>UI: Review and timeline pagination
```

Warden links incidents to decisions by ID. Two users can share an address, and the same address can acquire a new decision ID after cleanup. Matching by IP alone could put unrelated events in the same review.

## Worker observability

`GET /system` reads destination health, worker state and maintenance results. Queue counts and deadlines come from SQLite. Runner snapshots describe the current process.

```mermaid
flowchart TD
    API["GET /system"] --> H[Destination health]
    API --> S[Worker snapshot]
    API --> T[Maintenance task results]
    S --> E[Enforcement runner]
    S --> N[Notification runner if enabled]
    S --> M[Maintenance runner]
    S --> Q[Queue counts and deadlines]
    H --> DB[(SQLite)]
    Q --> DB
```

## Delivery retry backoff

Warden records each attempt and its retry deadline in SQLite. The default delay doubles from 10 seconds to a maximum of 5 minutes. Set `delivery.retry-initial-delay` and `delivery.retry-max-delay` to change those bounds. A late success for a superseded revision stays in the history without advancing the current acknowledgement or changing its backoff.

The notification worker has its own queue and attempt counts. A manual retry preserves previous attempts. Expiry subscriptions belong to an IP and enforcement destination. Warden keeps the recipient identity until it consumes the subscription.

## Expiry and release workflows

The enforcement worker checks for expired sources before delivering pending updates. A manual release removes sources at the selected destinations and resets counting for those targets. Both operations recalculate the remaining ban for each affected destination. See [Ban lifecycle](ban-lifecycle.md).

## Decision revision audit trail

When the desired state or expiry changes at any destination, Warden saves the revision, cause, timestamp and active sources in the same transaction. `GET /decisions/history` reads these revisions. `GET /deliveries` shows the current revision at each destination, including releases awaiting acknowledgement.

Notification jobs store the decision ID, incident ID, IP and occurrence time when available. Timeline queries read these fields directly. Cleanup can remove old history, including the incident that triggered a ban. Observation retention covers the longest configured detection window and lasts at least 24 hours. Incident retention has its own setting.

## Provider boundaries

Warden builds a catalog from the named Cloudflare and webhook definitions. It validates names, roles and attempt limits before resolving credentials. Each provider validates its configuration, identifies its external resource and builds outgoing requests. Bootstrap checks for conflicting ownership and binds destination identities in SQLite. A destination with outstanding work cannot silently switch to another resource.

Observe-only mode validates enforcement settings but skips provider construction for enforcement. Notifications can still run. Notifykit sends one webhook request per attempt. Warden owns the HTTP limits, URL policy, retry schedule and stored outcome.

## Policy and persistence boundaries

| Package under `internal/`                                 | Responsibility                                                                     |
| --------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| `application/events` and `application/detection`          | Validate incoming events, match rules and evaluate thresholds.                     |
| `application/ingestion`                                   | Coordinate observation, incident and ban writes in one transaction.                |
| `application/bans`                                        | Apply source and expiry rules, reconcile destinations and validate review queries. |
| `application/enforcement` and `application/notifications` | Run the two delivery queues and decide when to retry.                              |
| `application/activity` and `application/system`           | Read event history and collect worker snapshots.                                   |
| `application/overview` and `application/query`            | Connect the domain readers and validate shared pagination bounds.                  |
| `sqlite`                                                  | Store policy results, supply read snapshots and wake workers after commit.         |
| `bootstrap` and `command/serve`                           | Construct providers and manage the database, workers and listeners.                |

## Managing Keycloak bans

Use `warden list-active` to find the current decision ID. Run `warden inspect DECISION_ID` for active sources and delivery attempts, or open the record in the Web UI to see the Keycloak events alongside the ban history. An IP ban leaves Keycloak accounts unchanged.
