# Web UI

[Warden Web UI](https://github.com/gi8lino/keycloak-warden-webui) lets administrators manage bans and investigate incidents in a browser. Warden runs independently of the Web UI.

## Review a ban

Search **Bans** by IP address or Keycloak context. Open a row to see the rule, timeline and delivery status. A **Recorded** row has no retained ban. An observe-only rule can show what it would have blocked.

- **Manage ban** opens source, release and retry controls for a retained ban.
- **System** shows workers, destination health, notifications and database maintenance tasks.
- **Configuration** shows the active rules and destinations. Edit Warden’s configuration file to change them.
- **Users** manages Web UI administrators and external identities.

## Architecture

The Web UI calls Warden’s administrative API on the application listener. The management listener serves operational checks.

```mermaid
flowchart TD
    B[Browser] -->|Session cookie| U[Web UI]
    U -->|Accounts and sessions| A[(Web UI SQLite)]
    U -->|Bearer token| W[Warden application listener]
    W -->|Bans and delivery history| D[(Warden SQLite)]
    W -->|Ban or release| F[Enforcement destinations]
    W -->|Alerts| N[Notification destinations]
```

The Web UI supports local accounts, Keycloak OIDC and trusted proxies. The administrator token stays on the Web UI server.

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
