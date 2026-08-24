#!/bin/sh
set -eu

: "${SENTINEL_API_KEY:?SENTINEL_API_KEY is required}"
envsubst '${SENTINEL_API_KEY}' < /etc/nginx/templates/sentinel.conf.template > /tmp/nginx.conf
nginx -t -c /tmp/nginx.conf -p /tmp
exec nginx -c /tmp/nginx.conf -p /tmp -g 'daemon off;'
