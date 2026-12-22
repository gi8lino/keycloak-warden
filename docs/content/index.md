# Keycloak Warden

Warden verifies signed events from [Keycloak Snitch](https://github.com/gi8lino/keycloak-snitch) and evaluates each matching rule. Rules can request IP bans through Cloudflare or HTTP webhooks and send notifications independently.

## What is an incident?

A rule that counts five failed logins from one IP in a minute records an incident on the fifth failure. Further failures can extend a ban without creating another incident.

| Term | Meaning |
| --- | --- |
| **Event** | An individual action reported by Keycloak through Snitch, such as a failed login or an administrator creating a user. |
| **Incident** | A record of when a rule reached its threshold. Rules with a threshold of one record each matching event. |
| **Ban decision** | Warden's desired blocking state for an IP address at selected enforcement destinations. It can result from a rule or a manual action. |
| **Delivery** | A ban update or notification sent to one destination. Delivery has its own status and may require several attempts. |

See [Detection rules](detection-rules.md) for thresholds and actions.

```mermaid
flowchart LR
    A[Keycloak] --> B[Snitch]
    B --> C[Warden]
    C --> D[Cloudflare]
    C --> E[Webhook receiver]
```

## How Warden handles bans

Rules can count events or distinct identities in a sliding window. You can also ban or release an IP through the CLI or authenticated API.

Warden stores decisions, sources and acknowledgements in SQLite. It retries failed updates separately for each destination. Health probes and optional Prometheus metrics use a separate management listener.

## Get started

1. [Run the local demo](getting-started.md) with Docker Compose and a real Keycloak instance.
2. [Configure rules and destinations](configuration.md) for your environment.
   See [Detection rules](detection-rules.md) for the complete rule reference and examples.
3. [Deploy Warden](deployment.md) and connect Keycloak Snitch.

For how reconciliation, expiration, and storage work, see [Architecture](architecture.md). For manual bans and diagnostics, see [CLI](cli.md), [API](api.md), and [Operations](operations.md).

[Browse the source on GitHub](https://github.com/gi8lino/keycloak-warden) · [Download a release](https://github.com/gi8lino/keycloak-warden/releases)
