# Keycloak Warden

<p align="center">
  <img src="docs/assets/warden.svg" alt="Keycloak Warden" width="240" />
</p>

Warden manages IP bans for Keycloak. [Snitch](https://github.com/gi8lino/keycloak-snitch) forwards user and admin events. When a rule reaches its threshold, Warden records an incident. A rule can block an IP, send a notification, or do both.

Use observe-only mode to test rules before enabling enforcement. You can protect IP addresses and CIDR ranges, or ban an address manually through the [Web UI](https://github.com/gi8lino/keycloak-warden-webui), CLI or API.

Warden stores bans and delivery attempts in SQLite. If a destination stops responding, Warden retries the update. Once retries run out, an administrator can retry the current revision without losing earlier attempts.

## How it works

The following overview omits storage and asynchronous delivery.

```mermaid
flowchart LR
    K[Keycloak] --> S[Snitch]
    S -->|Signed events| W[Warden]
    U[Web UI or CLI] -->|Admin API| W
    W -->|Ban or release| F[Cloudflare or enforcement webhook]
    W -->|Notification| N[Slack, Teams or webhook]
```

## Quick start

Run the local Docker Compose demo with Keycloak, Snitch, Warden, and a webhook receiver:

```sh
make e2e-up
make e2e-logs
```

Open the [demo Keycloak realm](http://127.0.0.1:18080/realms/warden-e2e/account/) and attempt to sign in as `demo` with an incorrect password twice within one minute.

Check the logs for the rule match and the ban request that Hookglass received.

Stop the demo.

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

[Warden Web UI](https://github.com/gi8lino/keycloak-warden-webui) is optional. Sign in to manage bans, investigate incidents, check delivery attempts, retry failed deliveries or run database maintenance.

![Warden Web UI](https://gi8lino.github.io/keycloak-warden-webui/assets/screenshots/light/dashboard.png)

- [Repository](https://github.com/gi8lino/keycloak-warden-webui)
- [Documentation](https://gi8lino.github.io/keycloak-warden-webui/)
- [Screenshots](https://gi8lino.github.io/keycloak-warden-webui/screenshots/)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
