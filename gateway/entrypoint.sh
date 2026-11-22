#!/bin/sh
# The gateway carries no secrets: it forwards each caller's own credentials.
# Only the upstream addresses are configurable (Compose service names by default).
set -eu
export BACKEND_UPSTREAM="${BACKEND_UPSTREAM:-backend:8000}"
export EDGE_UPSTREAM="${EDGE_UPSTREAM:-sentinel-go:8081}"
export FRONTEND_UPSTREAM="${FRONTEND_UPSTREAM:-frontend:8080}"
envsubst '${BACKEND_UPSTREAM} ${EDGE_UPSTREAM} ${FRONTEND_UPSTREAM}' \
  < /etc/nginx/templates/sentinel.conf.template > /tmp/nginx.conf
nginx -t -c /tmp/nginx.conf -p /tmp
exec nginx -c /tmp/nginx.conf -p /tmp -g 'daemon off;'
