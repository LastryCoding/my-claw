#!/usr/bin/env bash
# Intended for a clean, dedicated VPS. A package includes server.tar.gz and its digest.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
action=${1:-}
host=${2:-}
[[ "$host" =~ ^[a-z0-9][a-z0-9.-]{1,251}[a-z0-9]$ ]] || { echo 'Expected an IPv4 address or host name.' >&2; exit 2; }
case "$action" in
  inspect) exec bash check.sh "$host" ;;
  pair)
    bash https.sh status --host "$host" >/dev/null || exit 36
    exec bash install.sh pair --host "$host" ;;
  status)
    bash install.sh status --host "$host"
    exec bash https.sh status --host "$host" ;;
  apply) [[ ${3:-} == --yes ]] || { echo 'Confirm with --yes.' >&2; exit 2; } ;;
  *) echo 'Usage: bash run.sh inspect|apply|status|pair HOST [--yes]' >&2; exit 2 ;;
esac
# A change in the plan between review and apply cancels the installation.
result=$(bash check.sh "$host" applying)
read -r proto ok distro mode driver memory disk <<< "$result"
[[ "$proto $ok" = "EASY1 OK" ]] || { echo "$result" >&2; exit 31; }
[[ -z ${4:-} || "$4" == "$distro-$mode-$driver" ]] || exit 31
bash https.sh plan --host "$host" >/dev/null
exec 8<"$PWD"
flock -n 8 || exit 31
sha256sum --status -c sources.sha256 || exit 32
if [[ "$driver" = install ]]; then
  if [[ "$distro" = ubuntu ]]; then
    extras=(docker-compose-v2 docker-buildx)
  else
    extras=(docker-cli docker-compose docker-buildx)
  fi
  export DEBIAN_FRONTEND=noninteractive
  apt-get -o DPkg::Lock::Timeout=180 update || exit 33
  apt-get --no-remove -o DPkg::Lock::Timeout=180 install -y --no-install-recommends \
    ca-certificates curl python3 procps iproute2 age docker.io "${extras[@]}" || exit 33
  systemctl enable --now docker || exit 33
else
  for bin in age curl ss pgrep; do command -v "$bin" >/dev/null || exit 33; done
fi
bash images.sh --yes || exit 34
bash install.sh apply --host "$host" --yes || exit 35
bash https.sh apply --host "$host" --yes || exit 36
echo 'Installation checked. Request pairing from the administrative channel.'
