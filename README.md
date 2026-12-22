# Keycloak Warden

<p align="center">
  <img src="docs/assets/warden.svg" alt="Keycloak Warden" width="240" />
</p>

Warden checks user and administrative events from [Keycloak Snitch](https://github.com/gi8lino/keycloak-snitch) against your detection rules. When a rule reaches its threshold, Warden records an incident. Rules can block IPs through Cloudflare or HTTP webhooks. You can configure notifications to Slack, Teams or a webhook independently of blocking.

Use observe-only mode to see which IPs Warden would ban. You can also ban addresses manually and protect individual IPs or CIDR ranges.

Warden stores decisions and revision history in SQLite. It retries failed deliveries automatically. If retries run out, you can retry the current revision without losing the previous attempts.

Cloudflare and webhook requests always use `User-Agent: warden/<version>`. Destination settings cannot override this header.

## How it works

```mermaid
flowchart LR
    K["Keycloak"] --> S["Snitch"]
    S -->|"Signed events"| W["Warden"]
    W --> C["Cloudflare"]
    W --> H["Webhook receiver"]
```

## Quick start

Run the local Docker Compose demo with Keycloak, Snitch, Warden, and a webhook receiver:

```sh
make e2e-up
make e2e-logs
```

Open the [demo Keycloak realm](http://127.0.0.1:18080/realms/warden-e2e/account/) and attempt to sign in as `demo` with an incorrect password twice within one minute.

Watch the logs to see Warden detect the failures, create a ban, and deliver the notification.

Stop the demo with:

```sh
make e2e-down
```

For production, generate independent Snitch and administrator credentials with `openssl rand -hex 32` (64 hexadecimal characters per credential). See the [configuration guide](https://gi8lino.github.io/keycloak-warden/configuration/#credential-lengths-and-generation) for required values and how to share them between services.

## Documentation

Full documentation is available at **[gi8lino.github.io/keycloak-warden](https://gi8lino.github.io/keycloak-warden/)**.

- [Getting Started](https://gi8lino.github.io/keycloak-warden/getting-started/)
- [Configuration](https://gi8lino.github.io/keycloak-warden/configuration/)
- [Built-in Rules](https://gi8lino.github.io/keycloak-warden/builtin-rules/)
- [Architecture](https://gi8lino.github.io/keycloak-warden/architecture/)
- [CLI Reference](https://gi8lino.github.io/keycloak-warden/cli/)
- [Deployment](https://gi8lino.github.io/keycloak-warden/deployment/)
- [Operations](https://gi8lino.github.io/keycloak-warden/operations/)

## Web UI

[Warden Web UI](https://github.com/gi8lino/keycloak-warden-webui) is an optional, authenticated administration interface for Warden.

It provides a browser-based interface for managing bans, investigating security incidents, monitoring deliveries, retrying failed deliveries, and performing database maintenance.

![Warden Web UI](https://gi8lino.github.io/keycloak-warden-webui/assets/screenshots/light/dashboard.png)

- [Repository](https://github.com/gi8lino/keycloak-warden-webui)
- [Documentation](https://gi8lino.github.io/keycloak-warden-webui/)
- [Screenshots](https://gi8lino.github.io/keycloak-warden-webui/screenshots/)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
