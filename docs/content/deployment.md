# Deployment

Warden is a single Go service backed by a persistent SQLite database. Deploy **one replica** per database and configure its application and management listeners independently.

## Kubernetes example

The repository includes complete [Kubernetes manifests](https://github.com/gi8lino/keycloak-warden/tree/main/deploy/kubernetes) for a Deployment, Service, persistent volume claim, configuration, and secret template.

1. Set the release image tag in `deploy/kubernetes/deployment.yaml`.
2. Provide the Warden administrator token, Snitch signing secret, and provider credentials through Kubernetes Secrets.
3. Edit `deploy/kubernetes/warden.yaml` to configure your rule and destinations.
4. Apply the manifests.

```sh
kubectl apply -k deploy/kubernetes
kubectl -n keycloak rollout status deployment/keycloak-warden
```

The example uses an application Service on port `8080`, a management listener on port `8081`, and a persistent SQLite volume. The Deployment uses a `Recreate` strategy to avoid two instances sharing a database.

## Generate deployment credentials

Generate two independent values with `openssl rand -hex 32`, one for the Snitch signing secret and one for the administrator token. Each result is 64 hexadecimal characters representing 32 random bytes. Warden recommends this length but does not enforce a minimum. Store the literal generated values in Kubernetes Secrets; do not decode the hex text. Reuse the Snitch secret in Keycloak and Warden, and reuse the admin token in Warden and any administrative clients. Leave the admin token empty only if the administrative API is not needed. See [Configuration](configuration.md#credential-lengths-and-generation) for the exact requirements.

## Configure Snitch

Enable the Snitch event listener in Keycloak and set the destination and signing secret to match Warden:

```yaml
- name: KC_SPI_EVENTS_LISTENER__SNITCH__WEBHOOK_URL
  value: http://keycloak-warden:8080/events
- name: KC_SPI_EVENTS_LISTENER__SNITCH__WEBHOOK_SECRET
  valueFrom:
    secretKeyRef:
      name: keycloak-snitch
      key: KC_SPI_EVENTS_LISTENER__SNITCH__WEBHOOK_SECRET
- name: KC_SPI_EVENTS_LISTENER__SNITCH__EVENT_TYPES
  value: LOGIN_ERROR
```

Use your real Service name and application route prefix if customized. Snitch and Warden **must use the same signing key**.

## Public exposure and secrets

- Send Snitch events over an appropriate trusted network path; protect application access at your ingress and network layer.
- Do not expose the management listener publicly unless your environment explicitly protects it.
- Keep the SQLite database on persistent storage and back it up before upgrades.
- Restrict the administrative API with `--admin-token`; without a token, its routes are disabled.
- When using Cloudflare, restrict the API token to the intended zone and required permissions.

## Upgrades

Check the [release notes](https://github.com/gi8lino/keycloak-warden/releases), back up the database, and deploy one instance at a time. Database migrations run automatically on startup. Warden takes a nonblocking OS lock on `<database>.lock` before migration and holds it until shutdown. Use one database path on a filesystem that supports advisory locks. A second instance using that path exits immediately. The OS releases ownership after a crash; leave the lock file in place. Missing database parent directories are created with owner-only permissions (subject to the process umask).

See [Operations](operations.md) for health endpoints and baseline migration maintenance.

### Destination-scoped schema reset

This breaking release requires a fresh database and updated YAML configuration. There is no conversion of the previous schema. Before switching database paths, release existing bans and confirm that all external providers have reconciled them, drain pending notifications, and back up the old database. Deleting SQLite data does not release Cloudflare rules or external firewall blocks.

Upgrade WebUI to a version supporting destination-specific desired revisions and notification occurrence IDs. Update notification templates to use the new typed envelope. See [Configuration](configuration.md).

### Destination-scoped manual routing

This release requires a fresh Warden database. Release and reconcile existing external blocks and drain notifications before replacing the database. The initial schema does not convert older databases. Upgrade WebUI and the Go client together with Warden.

### Timed release notifications

The numbered expiry-notification migration preserves databases already using the destination-scoped schema, including retained notification attempts and retries. It does not reconstruct subscriptions for existing bans. Back up the database before upgrading. Enable `send-resolved` on selected notification webhooks and update their templates. No reset is needed for this migration.
