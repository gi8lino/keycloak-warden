# Web UI

[Warden Web UI](https://github.com/gi8lino/keycloak-warden-webui) is an optional, authenticated administration interface for Keycloak Warden. Warden can run independently without the Web UI.

![Warden Web UI dashboard](https://gi8lino.github.io/keycloak-warden-webui/assets/screenshots/light/dashboard.png)

## Features

- View active bans, create manual bans and release IP addresses.
- Inspect decision history, ban sources and delivery attempts.
- Investigate user and administrative security incidents, including hypothetical bans in observe-only mode.
- Monitor enforcement and notification deliveries and retry exhausted deliveries.
- Inspect background workers and trigger database maintenance.
- Manage administrators, external identity mappings and theme preferences.

## Architecture

The Web UI communicates with Warden through its authenticated administrative API. It does not access Warden's SQLite database or modify its detection rules and destination configuration.

```mermaid
flowchart LR
    B[Browser] -->|Authenticated session| UI[Warden Web UI]
    UI -->|Administrative API| W[Keycloak Warden]
    UI --> U[(Web UI SQLite)]
    W --> D[(Warden SQLite)]
```

The Web UI maintains its own database for administrators, sessions and preferences. It supports local authentication, Keycloak OIDC and trusted-proxy authentication. Warden's administrator token remains on the server and is never exposed to the browser.

## Deployment

Enable Warden's administrative API by configuring `--admin-token` or `WARDEN__ADMIN_TOKEN`. For production, generate the Warden token with `openssl rand -hex 32` (64 hexadecimal characters; Warden enforces no minimum length). The Web UI must use the same literal token as `WARDEN_WEBUI__WARDEN_ADMIN_TOKEN` and a compatible Warden release. Do not generate a separate token for Web UI.

The Web UI supports two deployment models:

- **Sidecar:** Warden and Web UI run in the same Kubernetes Pod and communicate over loopback.
- **Standalone:** Web UI runs independently and connects to Warden's application listener. Remote connections use HTTPS by default; trusted internal HTTP connections require an explicit opt-in.

Both models use separate persistent SQLite databases. Keep the administrative API private and expose the browser interface over HTTPS.

## Documentation

For installation, configuration and usage, refer to the dedicated [Warden Web UI documentation](https://gi8lino.github.io/keycloak-warden-webui/):

- [Getting started](https://gi8lino.github.io/keycloak-warden-webui/getting-started/)
- [Screenshots](https://gi8lino.github.io/keycloak-warden-webui/screenshots/)
- [Authentication](https://gi8lino.github.io/keycloak-warden-webui/authentication/)
- [Administration](https://gi8lino.github.io/keycloak-warden-webui/administration/)
- [Deployment](https://gi8lino.github.io/keycloak-warden-webui/deployment/)

[Source code](https://github.com/gi8lino/keycloak-warden-webui) · [Releases](https://github.com/gi8lino/keycloak-warden-webui/releases)
