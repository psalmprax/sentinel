#!/bin/sh
# Starts nats-server with the users' passwords made safe for its configuration.
#
# nats.conf refers to $NATS_CORE_PASSWORD, $NATS_WORKER_PASSWORD and $NATS_EDGE_PASSWORD. NATS parses each
# value as configuration, so a password such as 6f3a... (a number followed by letters) stops it from starting.
# Each one is quoted and escaped here. NATS_<USER>_PASSWORD_FILE reads it from a mounted secret file instead.
# Keep this file identical to the copies in infra/k8s/nats.yaml, the Helm chart and the DR standby; tests
# compare them.
set -e
cr="$(printf '\r')"
nl='
'
for who in CORE WORKER EDGE; do
  file="$(eval "printf '%s' \"\${NATS_${who}_PASSWORD_FILE:-}\"")"
  if [ -n "$file" ]; then
    value="$(cat "$file")"
    # Trailing CR and LF are not part of the password (the clients drop them from their files too)
    while :; do
      case "$value" in
        *"$cr") value="${value%"$cr"}" ;;
        *"$nl") value="${value%"$nl"}" ;;
        *) break ;;
      esac
    done
  else
    value="$(eval "printf '%s' \"\${NATS_${who}_PASSWORD:-}\"")"
  fi
  [ -n "$value" ] || continue
  escaped="$(printf '%s' "$value" | sed 's/[\\"]/\\&/g')"
  export "NATS_${who}_PASSWORD=\"$escaped\""
done
exec nats-server "$@"
