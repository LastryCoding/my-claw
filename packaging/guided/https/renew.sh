#!/bin/sh
set -eu
check_certificate() {
  # The renewal file remembers the webroot, identifier and requested profile.
  if certbot renew --cert-name myclaw-easy --non-interactive --quiet \
      --no-random-sleep-on-renew --logs-dir /tmp/logs --work-dir /tmp/work >/dev/null 2>&1; then
    rm -f /tmp/renew-failed
  else
    touch /tmp/renew-failed
    return 1
  fi
}
if [ "${1:-}" = now ]; then
  check_certificate
  exit
fi
# Run at each restart too, including after a long server outage.
trap 'exit 0' TERM INT
while :; do
  check_certificate || :
  sleep 21600 &
  wait "$!"
done
