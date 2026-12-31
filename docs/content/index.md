# Keycloak Warden

Warden verifies signed events from [Keycloak Snitch](https://github.com/gi8lino/keycloak-snitch) and evaluates each matching rule. Rules can request IP bans through Cloudflare or HTTP webhooks and send notifications independently.

## What is an incident?

A rule that counts five failed logins from one IP in a minute records an incident on the fifth failure. Further failures can extend a ban without creating another incident.

| Term             | Meaning                                                                                                            |
| ---------------- | ------------------------------------------------------------------------------------------------------------------ |
| **Event**        | A Keycloak action that Snitch reports, such as a failed login or an administrator creating a user.                 |
| **Incident**     | A record that a rule reached its threshold. A threshold of one produces an incident for every matching event.      |
| **Ban decision** | Whether Warden should block an IP at each selected destination. A rule or an administrator can make this decision. |
| **Delivery**     | A ban update or notification for one destination. Warden tracks its status across attempts.                        |

See [Detection rules](detection-rules.md) for thresholds and actions.

The following overview omits storage and asynchronous delivery.

```mermaid
flowchart LR
    K[Keycloak] --> S[Snitch]
    S -->|Signed events| W[Warden]
    U[Web UI or CLI] -->|Admin API| W
    W -->|Ban or release| F[Cloudflare or enforcement webhook]
    W -->|Notification| N[Slack, Teams or webhook]
```

## How Warden handles bans

Rules can count events or distinct identities in a sliding window. You can also ban or release an IP through the CLI or authenticated API.

Warden stores decisions, sources and acknowledgements in SQLite. It retries failed updates separately for each destination. Health probes and optional Prometheus metrics use a separate management listener.

## Get started

1. [Run the local demo](getting-started.md) with Docker Compose and Keycloak.
2. [Configure rules and destinations](configuration.md). See [Detection rules](detection-rules.md) for examples.
3. [Deploy Warden](deployment.md) and connect Keycloak Snitch.

For how reconciliation, expiration, and storage work, see [Architecture](architecture.md). For manual bans and diagnostics, see [CLI](cli.md), [API](api.md), and [Operations](operations.md).

[Browse the source on GitHub](https://github.com/gi8lino/keycloak-warden) · [Download a release](https://github.com/gi8lino/keycloak-warden/releases)
