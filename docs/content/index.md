# Keycloak Warden

**Detect security events and protect your Keycloak services.**

Warden receives authenticated security events from [Keycloak Snitch](https://github.com/gi8lino/keycloak-snitch), evaluates named detection rules, records security incidents, and keeps the desired ban state synchronized with Cloudflare and/or HTTP webhook destinations.

## What is an incident?

An **incident** is a record that a detection rule reached its threshold—for example, five failed logins from one IP address within a minute. It signals activity worth investigating, not necessarily a confirmed attack. Depending on the rule, Warden may only record it, send a notification, request a ban, or do both. An incident does not prove that an IP was successfully blocked.

| Term | Meaning |
| --- | --- |
| **Event** | An individual action reported by Keycloak through Snitch, such as a failed login or an administrator creating a user. |
| **Incident** | A recorded rule threshold crossing. Rules with a threshold of one record each matching event. |
| **Ban decision** | Warden's desired blocking state for an IP address at selected enforcement destinations. It can result from a rule or a manual action. |
| **Delivery** | The work of sending a ban-state update or a notification to one destination. Delivery has its own status and may require several attempts. |

Notifications and enforcement are independent: a notification can arrive even when no ban was requested or a blocking update has failed. Repeated events above a rule's threshold may extend a ban without creating another incident.

See [Detection rules](detection-rules.md) for thresholds and actions.

```mermaid
flowchart LR
    A[Keycloak] --> B[Snitch]
    B --> C[Warden]
    C --> D[Cloudflare]
    C --> E[Webhook receiver]
```

## Why Warden?

- **Focused detection.** Named rules for user and administrative events, with sliding windows and distinct identity counting.
- **Authenticated ingestion.** Snitch signs outbound events; Warden verifies the shared HMAC secret.
- **Durable decisions.** SQLite persists ban decisions, sources, and destination delivery acknowledgements.
- **Independent delivery.** Named Cloudflare zones and webhook endpoints each receive updates, with retries.
- **Operator control.** Ban and unban addresses via the CLI and authenticated application API.
- **Simple operations.** A single Go service, separate application and management listeners, health probes, and optional Prometheus metrics.

## Get started

1. [Run the local demo](getting-started.md) with Docker Compose and a real Keycloak instance.
2. [Configure rules and destinations](configuration.md) for your environment.
   See [Detection rules](detection-rules.md) for the complete rule reference and examples.
3. [Deploy Warden](deployment.md) and connect Keycloak Snitch.

For how reconciliation, expiration, and storage work, see [Architecture](architecture.md). For manual bans and diagnostics, see [CLI](cli.md), [API](api.md), and [Operations](operations.md).

[Browse the source on GitHub](https://github.com/gi8lino/keycloak-warden) · [Download a release](https://github.com/gi8lino/keycloak-warden/releases)
