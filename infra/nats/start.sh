#!/bin/sh
# Starts nats-server with the users' passwords made safe for its configuration.
#
# nats.conf refers to users' passwords as $NATS_<NAME>_PASSWORD (NATS_CORE_PASSWORD, NATS_WORKER_PASSWORD,
# NATS_EDGE_PASSWORD; on the federation cluster one per bank). NATS parses each value as configuration, so a
# password such as 6f3a... (a number followed by letters) stops it from starting. Each one is quoted and
# escaped here. NATS_<NAME>_PASSWORD_FILE reads it from a mounted secret file instead.
# Keep this file identical to the copies in infra/k8s/nats.yaml, the Helm chart and the DR standby; tests
# compare them.
set -e
cr="$(printf '\r')"
nl='
'
names="$(env | sed -n 's/^\(NATS_[A-Z0-9_]*_PASSWORD\)\(_FILE\)\{0,1\}=.*/\1/p' | sort -u)"
for name in $names; do
  file="$(eval "printf '%s' \"\${${name}_FILE:-}\"")"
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
    value="$(eval "printf '%s' \"\${${name}:-}\"")"
  fi
  [ -n "$value" ] || continue
  escaped="$(printf '%s' "$value" | sed 's/[\\"]/\\&/g')"
  export "$name=\"$escaped\""
done
exec nats-server "$@"
