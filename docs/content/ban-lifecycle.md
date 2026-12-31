# Ban lifecycle

Warden separates ban policy from external enforcement. The application calculates the desired state of an IP address and persists it in SQLite. An independent enforcement worker reconciles that state with configured destinations, such as Cloudflare or an HTTP webhook.

A successful administrative request confirms that the desired state was committed, not that every destination has applied it.

## Ban sources and decisions

A ban source represents a reason to block an address. Warden maintains independent manual and automatic sources for each IP and destination. A decision represents the effective state of that address and has a stable UUIDv7 identifier and an incrementing revision.

| Active sources | Desired state                           |
| -------------- | --------------------------------------- |
| None           | `unbanned`                              |
| One            | `banned` until that source expires      |
| Multiple       | `banned` until the latest active expiry |

Extending a source never shortens its existing expiry. The IP-wide revision advances when any destination state or expiry changes. Each changed destination adopts the new revision; unchanged destinations retain their desired revision and retry state. A source edit that does not affect the decision is recorded separately and does not create a new enforcement revision.

## Reconciliation workflows

Warden compares the remaining sources at each destination after every manual change, rule match or expiry.

```mermaid
flowchart TD
    M[Manual ban] --> A[Add or extend a manual source]
    R[Rule requests a ban] --> B[Add or extend an automatic source]
    L[Manual release] --> C[Remove selected sources and reset counts]
    E[Expiry deadline] --> D[Remove elapsed sources]
    A --> Q{Any destination state or expiry changed?}
    B --> Q
    C --> Q
    D --> Q
    Q -->|Yes| V[Save revision and update affected destinations]
    Q -->|No| S[Keep current revision]
    V --> T[Commit transaction]
    S --> T
    T -->|New enforcement work| W[Wake enforcement worker]
```

### Manual ban

`POST /bans` decodes the request and parses the IP address and duration. `AdminService.BanManual` checks the requested values and rejects protected addresses, observe-only operation and requests without enforcement destinations.

`ApplyManualBan` opens a decision transaction. Its callback extends the manual source and calls `ReconcileDecisionWithCause` with the manual change cause. Reconciliation reads the previous decision and active sources, calculates the effective state using `Reconcile`, and passes the result to `SaveDecision` for persistence.

The source mutation, effective decision, revision journal and delivery synchronization are committed together. A failed transaction rolls back its changes.

### Automatic ban

`POST /events` receives an authenticated event from Snitch. The ingestion service normalizes the event, selects matching detection rules and excludes protected addresses from ban rules.

Within an observation transaction, Warden deduplicates the event and counts matching observations in each rule's configured window. When a rule meets its threshold, its configured ban duration becomes eligible. If several rules qualify, the longest requested duration is used independently for each selected destination.

`ApplyAutomaticBan` extends the automatic source and reconciles the decision within the same observation transaction. The ingestion service persists incidents, then explicitly enqueues notifications for their configured recipients within the same transaction. A threshold crossing creates an incident; later qualifying events may extend the ban without creating another incident.

Observe-only mode records hypothetical automatic bans and incidents without creating enforcement decisions or delivery work.

### Manual release

`POST /bans/{id}/release` validates the decision identifier and calls `AdminService.Release`. `ReleaseSources` opens a transaction and retrieves the active decision.

The transaction removes both manual and automatic sources for selected destinations, advances the observation generation, records destination-specific counting cutoffs, and reconciles the decision with the release change cause. Omitted targets clear all sources and establish an IP-wide counting cutoff. Other destinations retain their original sources and count history. Existing event identities remain available for replay protection.

With no active sources remaining, the effective state becomes `unbanned`. The release is recorded as a new revision and queued for enforcement. A released decision retains its stable identity and historical information.

### Automatic expiration

The enforcement worker calls `ExpiryService.Expire` before processing pending deliveries. `ExpireSources` opens a decision transaction, removes elapsed sources and reconciles the affected decisions. Reconciliation consumes expiry subscriptions and explicitly enqueues notifications for eligible recipients before committing.

A destination remains banned while another source for that destination is active. Expiration of its final source creates an `unbanned` revision for that destination alone. The IP-wide decision remains banned while any destination is banned.

```mermaid
flowchart TD
    A[Remove expired sources] --> B{Any source left for this destination?}
    B -->|Yes| C[Use the latest remaining expiry]
    B -->|No| D[Request release]
    C --> E{Desired state or expiry changed?}
    D --> E
    E -->|Yes| F[Queue destination update]
    E -->|No| G[Keep current delivery state]
    F --> H[Commit]
    G --> H
    H -->|Pending work| J[Deliver update]
```

## Asynchronous enforcement and worker wake-ups

SQLite stores decisions and delivery jobs. Go channels wake workers when the work or its next deadline may have changed.

When a manual change creates a delivery job, the API can return as soon as SQLite commits. The administrator may receive a response before the firewall sees the update.

```mermaid
sequenceDiagram
    participant H as Admin API
    participant B as Ban service
    participant S as SQLite
    participant W as Enforcement worker
    participant P as Destination

    H->>B: Ban or release an IP
    B->>S: Begin transaction and update sources
    S-->>B: Current decision and remaining sources
    B->>S: Save changed revision and queue delivery
    opt Notification recipients selected
        B->>S: Queue notification
    end
    B->>S: Commit
    S--)W: Signal pending work
    S-->>B: Commit succeeded
    par Respond to the administrator
        B-->>H: Committed record
    and Deliver the update
        W->>S: Check expirations and read eligible jobs
        S-->>W: Current destination revision
        W->>P: Send ban or release
        P-->>W: Result
        W->>S: Record attempt and acknowledgement or retry
    end
```

### Wake-up channels

The SQLite store owns two independent buffered channels, each with capacity one:

| Channel              | Receiver               | Purpose                                   |
| -------------------- | ---------------------- | ----------------------------------------- |
| `enforcementWakeup`  | `EnforcementWakeup()`  | Enforcement work or source expiry changes |
| `notificationWakeup` | `NotificationWakeup()` | Notification queue changes                |

The store records transaction changes in `enforcementChanged` and `notificationChanged`. After a successful commit, it signals the corresponding worker:

```go
if state.enforcementChanged {
    wake(s.enforcementWakeup)
}

if state.notificationChanged {
    wake(s.notificationWakeup)
}
```

Explicit delivery retry operations also signal the appropriate worker after committing their changes. A failed transaction does not emit a wake-up for rolled-back work.

The `wake` helper coalesces pending signals without blocking the caller:

```go
func wake(wakeup chan struct{}) {
    select {
    case wakeup <- struct{}{}:
    default:
    }
}
```

If the channel already contains a signal, no additional signal is required: the worker will read the persisted queue again. Source changes can wake enforcement even if the effective decision is unchanged, because the next expiry deadline may have changed.

### Waiting for work

The enforcement runner processes ready work, calculates its next deadline and waits for a signal using:

```go
waitUntil(ctx, q.EnforcementWakeup(), deadline)
```

The notification runner uses its own channel and notification retry deadline:

```go
waitUntil(ctx, queue.NotificationWakeup(), deadline)
```

Workers wake on a channel signal, a scheduled deadline or cancellation. When no deadline exists, the worker waits for a signal or cancellation. Storage failures use a bounded retry delay.

The channels are process-local and do not survive restart. This does not lose work because the workers read the durable queues on startup. No external message broker is required.

## Delivery and acknowledgements

The enforcement worker selects eligible unacknowledged current revisions through `Next`. It respects retry deadlines and does not select already expired bans. `dispatch` invokes the configured provider outside the decision transaction:

```go
err = target.Provider.Deliver(ctx, job.Decision)
```

The Cloudflare provider discovers rules by Warden ownership and IP address. For a banned decision, it creates the owned rule only if it does not already exist. For an unbanned decision, it removes matching owned rules. HTTP webhook destinations receive the desired decision instead.

`Finish` records each completed attempt. Successful delivery acknowledges the attempted revision; failed delivery schedules a retry or marks the revision exhausted according to its configured attempt budget. An obsolete attempt cannot advance acknowledgements or retry scheduling for a newer decision.

For example, one destination might progress through these states:

| Event                  | Desired revision | Desired state | Acknowledged revision |
| ---------------------- | ---------------- | ------------- | --------------------- |
| Ban committed          | 1                | `banned`      | 0                     |
| Ban delivered          | 1                | `banned`      | 1                     |
| Ban extended           | 2                | `banned`      | 1                     |
| Extension delivered    | 2                | `banned`      | 2                     |
| Release committed      | 3                | `unbanned`    | 2                     |
| Release delivery fails | 3                | `unbanned`    | 2                     |
| Release retry succeeds | 3                | `unbanned`    | 3                     |

A newer desired revision than the acknowledged revision means an enforcement obligation remains. An exhausted release may leave an IP blocked externally even though Warden's desired state is `unbanned`.

Incident notifications use a separate delivery queue and worker. They deliver immutable incident payloads, not ban decisions, and do not change enforcement acknowledgements. Manual bans and releases optionally enqueue immutable administrative notifications in their own transaction, using `manual.notify` or the explicit operation selection. These are not synthetic incidents. Notification destinations with `send-resolved: true` subscribe to effective timed releases when selected for a real ban incident or manual ban. The final source expiration for each destination consumes its persisted recipients and atomically queues a `ban-expired` occurrence. Manual release consumes the subscription without sending an expiry occurrence. Overlapping sources retain the union of eligible recipients until the effective destination ban ends. An expired ban is reconciled before admitting a new ban on the same IP, even if the scheduled worker has not run yet.

## Further reading

See [Architecture](architecture.md) for component responsibilities, [Detection rules](detection-rules.md) for automatic ban policy, [HTTP API](api.md) for administrative operations, and [Operations](operations.md) for worker status, retry monitoring and maintenance.
