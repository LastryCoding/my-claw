#!/usr/bin/env bash
# Run only the unprivileged transfer part against a private temporary directory.
set -euo pipefail
umask 077
lab=$(mktemp -d)
trap 'rm -rf -- "$lab"' EXIT
tools="$lab/tools"
mkdir "$tools"
printf '%s\n' '[[ $1 == pair ]] && echo invitation' >"$lab/run.sh"
tar -C "$lab" -czf "$lab/package" run.sh
digest=$(sha256sum "$lab/package" | cut -d' ' -f1)
release="$tools/build-$digest"
host=server.example.org
review=debian-fresh-install
sed -n '/^stage=$(mktemp /,$p' packaging/guided/receive.sh >"$lab/body.sh"
[[ -s "$lab/body.sh" ]]
# Model an ordinary test user as the owner. Never invoke a real service.
stat() { printf '0:%s\n' "$(command stat -c %a "$3")"; }
systemd-run() {
  [[ -f "$release/run.sh" ]]
  echo service >> "$lab/calls"
  return "$service_status"
}
attempt() (
  set -e
  service_status=$1
  source "$lab/body.sh"
)
expect_result() {
  local result
  set +e
  attempt "$2" < "$3" >"$lab/result"
  result=$?
  set -e
  [[ $result == "$1" ]]
  [[ -z $(find "$tools" -maxdepth 1 -name '.upload-*' -print -quit) ]]
}
# Truncated upload, then a completed upload whose service failed.
head -c 10 "$lab/package" >"$lab/partial"
expect_result 32 0 "$lab/partial"
[[ ! -e "$release" && ! -e "$tools/current" ]]
expect_result 35 35 "$lab/package"
[[ -d "$release" && ! -e "$tools/current" ]]
review=debian-resume-existing
expect_result 0 0 "$lab/package"
[[ $(readlink "$tools/current") == "$release" && $(cat "$lab/result") == invitation ]]
inode=$(command stat -c %i "$tools/current")
expect_result 0 0 "$lab/package"
[[ $(command stat -c %i "$tools/current") == "$inode" ]]
[[ $(find "$tools" -maxdepth 1 -name 'build-*' | wc -l) == 1 ]]
# Do not run changed cached scripts or retarget the active symlink.
echo changed >> "$release/run.sh"
expect_result 32 0 "$lab/package"
[[ $(wc -l < "$lab/calls") == 3 && $(readlink "$tools/current") == "$release" ]]
echo 'Receiver retry, interruption, cache verification and cleanup passed.'
