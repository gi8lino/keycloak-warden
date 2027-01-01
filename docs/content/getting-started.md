# Getting started

The fastest way to try Warden is its **local end-to-end Compose stack**, which starts Keycloak, the Snitch event listener, Warden, and a webhook receiver (Hookglass).

## Run locally without Docker

Run `make run` to start the local API with `dev/warden.yaml`. Warden needs no external services, so `make serve` starts the same process. Use `make ports` to see the saved event and health URLs. After stopping Warden, `make ports-reset` clears the assignments. This configuration records repeated login failures without external destinations. Use the Compose demo for enforcement and webhook delivery.

The local defaults are `development-admin-token` and `development-snitch-secret`. Keep these public demo credentials on loopback. Override `WARDEN__ADMIN_TOKEN`, `WARDEN__SNITCH_SECRET`, `WARDEN_ASSIGNED_PORT` or `CONFIG` as needed.

## Prerequisites

Install Docker with the Compose plugin, GNU Make, and `curl`. The first run downloads the pinned Keycloak Snitch release JAR.

## Run the demo

From the cloned [Warden repository](https://github.com/gi8lino/keycloak-warden):

```sh
git clone https://github.com/gi8lino/keycloak-warden.git
cd keycloak-warden
make e2e-up
make e2e-logs
```

The development stack listens on **127.0.0.1 only**:

| Service               | Local URL                                           |
| --------------------- | --------------------------------------------------- |
| Keycloak demo realm   | `http://127.0.0.1:18080/realms/warden-e2e/account/` |
| Warden event receiver | `http://127.0.0.1:18081/events`                     |
| Warden health checks  | `http://127.0.0.1:18082/readyz`                     |
| Hookglass receiver    | `http://127.0.0.1:18090/healthz`                    |

Open the Keycloak demo realm account page. Sign in as **`demo`**, intentionally using a wrong password twice within one minute. The demo rule has a threshold of two failures. Watch the logs for a ban decision and a webhook containing `"state":"banned"`.

The demo deliberately uses its own local credentials and sample realm. **Do not reuse its credentials in production.** Generate separate Snitch and administrator credentials with `openssl rand -hex 32` (one command per credential, producing 64 hexadecimal characters). See [credential lengths and generation](configuration.md#credential-lengths-and-generation) before deploying.

## Run the automated integration test

```sh
make test-e2e
```

The test resets the demo's dedicated SQLite volume, starts the services, performs real failed Keycloak logins, checks the outbound webhook, unbans the address, and verifies the release and metrics.

To stop the services without removing the demo data:

```sh
make e2e-down
```

To stop and remove the demo's SQLite volume:

```sh
make e2e-reset
```

## Next steps

Review [Configuration](configuration.md) to replace the development credentials and choose Cloudflare, a webhook, or both. For a production-ready Kubernetes example, see [Deployment](deployment.md).
