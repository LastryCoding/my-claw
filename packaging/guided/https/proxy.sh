#!/bin/sh
# The Certbot container changes the target of this symlink after issuance.
# No Docker API, PID namespace sharing or second copy of the key is needed.
set -eu
cert=/etc/letsencrypt/live/myclaw-easy/fullchain.pem
previous=$(readlink "$cert")
(
  while sleep 60; do
    next=$(readlink "$cert") || continue
    if [ "$previous" != "$next" ] && nginx -t && kill -HUP 1; then
      previous=$next
    fi
  done
) &
exec nginx -g 'daemon off;'
