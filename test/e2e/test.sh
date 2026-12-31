#!/bin/sh
# Exercise the real Keycloak -> Snitch -> Warden -> Hookglass header-verification path.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
project=${E2E_PROJECT:-keycloak-warden-e2e}
compose_file="$root/test/e2e/compose.yaml"
keycloak_url="http://127.0.0.1:${E2E_KC_PORT:-18080}/realms/warden-e2e"
warden_management="http://127.0.0.1:${E2E_MANAGEMENT_PORT:-18082}"
receiver_url="http://127.0.0.1:${E2E_RECEIVER_PORT:-18090}"
token_url="$keycloak_url/protocol/openid-connect/token"
response_file=$(mktemp)
success=false

compose() {
  docker compose -p "$project" -f "$compose_file" "$@"
}

cleanup() {
  if [ "$success" != true ]; then
    printf '\n--- End-to-end service logs ---\n' >&2
    compose logs --tail 100 >&2 || true
  fi
  rm -f "$response_file"
}
trap cleanup EXIT HUP INT TERM

wait_http() {
  url=$1
  label=$2
  attempt=0
  while [ "$attempt" -lt 120 ]; do
    if curl --silent --show-error --fail --max-time 3 --output /dev/null "$url" 2>/dev/null; then
      printf 'Ready: %s\n' "$label"
      return 0
    fi
    attempt=$((attempt + 1))
    sleep 1
  done
  printf 'Timed out waiting for %s (%s)\n' "$label" "$url" >&2
  return 1
}

active_bans() {
  compose exec -T warden /warden \
    list-active \
    --admin-token development-admin-token \
    -o json
}

receiver_logs() {
  compose logs --no-log-prefix receiver 2>&1
}

wait_for_active_ban() {
  attempt=0
  while [ "$attempt" -lt 30 ]; do
    bans=$(active_bans)
    id=$(printf '%s' "$bans" | jq -r '.[] | select(.decision.state == "banned") | .decision.id')
    if [ -n "$id" ]; then
      record=$(compose exec -T warden /warden inspect "$id" \
        --admin-token development-admin-token -o json)
      printf '%s' "$record" | jq -er --arg id "$id" '
        .[] | select(.decision.id == $id and .decision.state == "banned")
        | select(any(.sources[]; .kind == "automatic"))
        | .decision.ipAddress | select(length > 0)'
      return
    fi
    attempt=$((attempt + 1))
    sleep 1
  done
  printf 'No automatic ban after two real failed logins\n' >&2
  return 1
}

wait_for_webhook() {
  desired=$1
  attempt=0
  while [ "$attempt" -lt 30 ]; do
    if receiver_logs |
      grep -F 'event=webhook_received' |
      grep -F 'path=/header' |
      grep -F 'verified=true' |
      grep -Fq "\\\"state\\\":\\\"$desired\\\""; then
      return 0
    fi
    attempt=$((attempt + 1))
    sleep 1
  done
  printf 'Webhook for state=%s was not observed\n' "$desired" >&2
  return 1
}

# Wait for the optional Slack incident notification independently of enforcement.
wait_for_slack() {
  [ "$slack_enabled" = enabled ] || return 0
  attempt=0
  while [ "$attempt" -lt 30 ]; do
    if compose logs --no-log-prefix warden 2>&1 |
      grep -F 'event=notification_completed' |
      grep -Fq 'destination=slack-bot'; then
      return 0
    fi
    attempt=$((attempt + 1))
    sleep 1
  done
  printf 'Slack did not acknowledge the incident notification; check the Warden notification log.\n' >&2
  return 1
}

slack_enabled=$(docker inspect --format '{{index .Config.Labels "warden.e2e.slack"}}' "$(compose ps -q warden)")
wait_http "$warden_management/readyz" "Warden"
wait_http "$receiver_url/healthz" "Hookglass"

# Confirm that Hookglass rejects requests without the configured header.
code=$(curl --silent --show-error --max-time 10 \
  --output /dev/null --write-out '%{http_code}' \
  -X POST --data '{"state":"banned"}' "$receiver_url/header")
if [ "$code" != 401 ]; then
  printf 'Hookglass /header returned HTTP %s (expected 401)\n' "$code" >&2
  exit 1
fi

wait_http "$keycloak_url/.well-known/openid-configuration" "Keycloak"

for attempt in 1 2; do
  code=$(curl --silent --show-error --max-time 10 \
    --output "$response_file" \
    --write-out '%{http_code}' \
    --data-urlencode 'client_id=smoke' \
    --data-urlencode 'grant_type=password' \
    --data-urlencode 'username=demo' \
    --data-urlencode 'password=wrong-password' \
    "$token_url")

  if [ "$code" != 400 ] || ! grep -Fq 'invalid_grant' "$response_file"; then
    printf 'Login attempt %s returned HTTP %s (expected invalid_grant)\n' "$attempt" "$code" >&2
    cat "$response_file" >&2
    exit 1
  fi
  printf 'Verified real failed login %s/2\n' "$attempt"
done

ip=$(wait_for_active_ban)
printf 'Automatic ban: %s\n' "$ip"

wait_for_webhook banned
wait_for_slack
printf 'Verified header-authenticated banned-state webhook\n'

compose exec -T warden /warden unban "$ip" \
  --admin-token development-admin-token \
  --output json

wait_for_webhook unbanned
bans=$(active_bans)
if ! printf '%s' "$bans" | jq -e '. == []' >/dev/null; then
  printf 'Warden still reports an active ban after unban\n' >&2
  exit 1
fi
if ! curl --silent --fail "$warden_management/metrics" | grep -Fq 'warden_http_requests_total'; then
  printf 'Warden /metrics did not expose HTTP instrumentation\n' >&2
  exit 1
fi

# Warden records the Keycloak realm ID, not the display name. Keycloak assigns
# a fresh ID when importing this disposable realm, so discover it from the
# observed Snitch counter and require the decision counter to use the same ID.
metrics=$(curl --silent --show-error --fail "$warden_management/metrics")
realm_id=$(printf '%s\n' "$metrics" | sed -n 's/^warden_snitch_events_total{event_kind="user",event_type="LOGIN_ERROR",realm="\([^"]*\)"} 2$/\1/p')
if [ -z "$realm_id" ] || [ "$realm_id" = unknown ]; then
  printf 'Missing realm-specific Snitch login failure counter (2 events)\n' >&2
  exit 1
fi
if ! printf '%s\n' "$metrics" | grep -Fqx "warden_automatic_ban_decisions_total{trigger_realm=\"$realm_id\"} 1"; then
  printf 'Missing automatic ban decision counter for realm ID %s\n' "$realm_id" >&2
  exit 1
fi
printf 'Verified realm-specific metrics for realm ID %s\n' "$realm_id"

# Verify a real administrative event without creating another enforcement decision.
master_url="http://127.0.0.1:${E2E_KC_PORT:-18080}"
warden_url="http://127.0.0.1:${E2E_WARDEN_PORT:-18081}"
curl --silent --show-error --fail --max-time 10 --output "$response_file" \
  --data-urlencode 'client_id=admin-cli' \
  --data-urlencode 'grant_type=password' \
  --data-urlencode 'username=dev-admin' \
  --data-urlencode 'password=dev-admin-password' \
  "$master_url/realms/master/protocol/openid-connect/token"
admin_token=$(sed -n 's/.*"access_token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$response_file")
[ -n "$admin_token" ]
code=$(curl --silent --show-error --max-time 10 --output "$response_file" --write-out '%{http_code}' \
  -H "Authorization: Bearer $admin_token" -H 'Content-Type: application/json' \
  --data '{"username":"warden-admin-event-test","enabled":false}' \
  "$master_url/admin/realms/warden-e2e/users")
[ "$code" = 201 ]
admin_seen=false
for attempt in $(seq 1 30); do
  incidents=$(curl --silent --show-error --fail --max-time 3 \
    -H 'Authorization: Bearer development-admin-token' "$warden_url/incidents?kind=admin&rule=admin-audit")
  if printf '%s' "$incidents" | grep -Eq '"resourceType"[[:space:]]*:[[:space:]]*"USER"'; then
    admin_seen=true
    break
  fi
  sleep 1
done
[ "$admin_seen" = true ]
if active_bans | grep -Eq '"state"[[:space:]]*:[[:space:]]*"banned"'; then
  printf 'Administrative monitoring unexpectedly created a ban\n' >&2
  exit 1
fi
printf 'Verified administrative event recording\n'

notification_seen=false
for attempt in $(seq 1 30); do
  if receiver_logs | grep -F 'event=webhook_received' | grep -F 'verified=true' | grep -Fq '\"rule\":\"admin-audit\"'; then
    notification_seen=true
    break
  fi
  sleep 1
done
[ "$notification_seen" = true ]
printf 'Verified administrative incident notification without enforcement\n'

success=true
printf '\nEnd-to-end OK: real failed logins -> signed Snitch events -> automatic ban -> header-authenticated webhook -> unban -> unbanned-state webhook.\n'
printf 'Inspect Hookglass logs: make e2e-logs\n'
