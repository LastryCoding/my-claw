#!/usr/bin/env bash
# Executed over the verified SSH session, after review. stdin is the archive embedded in the app.
set -euo pipefail
umask 077
host=$1
review=$2
digest=$3
[[ "$host" =~ ^[a-z0-9][a-z0-9.-]{1,251}[a-z0-9]$ && "$review" =~ ^(ubuntu|debian)-(fresh|resume)-(existing|install)$ && "$digest" =~ ^[a-f0-9]{64}$ ]] || exit 31
[[ $EUID = 0 && ! -L /opt && $(stat -c '%u:%a' /opt) =~ ^0:7[05][05]$ ]] || exit 31
tools=/opt/myclaw-easy-tools
if mkdir -m 700 "$tools" 2>/dev/null; then
  printf '%s\n' easy-tools-v1 > "$tools/.easy-owner"
fi
[[ ! -L "$tools" && -d "$tools" && $(stat -c '%u:%a' "$tools") = 0:700 &&
   -f "$tools/.easy-owner" && ! -L "$tools/.easy-owner" && $(cat "$tools/.easy-owner") = easy-tools-v1 ]] || exit 31
exec 8<"$tools"
flock -n 8 || exit 31
# A disconnected phone may leave systemd running. Never clean up the directory
# passed to it. Only this upload's private staging area belongs to the shell.
stage=$(mktemp -d "$tools/.upload-XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
mkdir -m 700 "$stage/tree"
cd "$stage/tree"
head -c 10000001 >payload.tar.gz
printf '%s  payload.tar.gz\n' "$digest" | sha256sum --status -c - || exit 32
tar --no-same-owner -xzf payload.tar.gz
release="$tools/build-$digest"
if [[ -e "$release" || -L "$release" ]]; then
  # Never trust a cached script just because the directory name matches.
  [[ -d "$release" && ! -L "$release" && $(stat -c '%u:%a' "$release") = 0:700 ]] || exit 32
  diff -qr --no-dereference "$stage/tree" "$release" >/dev/null || exit 32
else
  mv -T "$stage/tree" "$release"
fi
cd "$release"
# The fixed unit keeps running if the phone sleeps. No credential or pairing data enters its journal.
systemd-run --wait --quiet --collect --unit=myclaw-easy-deploy \
  --property=RuntimeMaxSec=2400 --property=UMask=0077 \
  /usr/bin/env -i HOME=/root PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
  /bin/bash "$release/run.sh" apply "$host" --yes "$review" </dev/null >/dev/null
if [[ $(readlink "$tools/current" || :) != "$release" ]]; then
  [[ ! -e "$tools/current" || -L "$tools/current" ]] || exit 31
  ln -sT "$release" "$stage/current"
  mv -Tf "$stage/current" "$tools/current"
fi
# Pairing is deliberately outside systemd. Only this SSH channel sees the one-time invitation.
bash run.sh pair "$host"
