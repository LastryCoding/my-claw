#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
[[ ${1:-} == --yes ]] || { echo 'Confirm with --yes.' >&2; exit 2; }
unset DOCKER_CONTEXT DOCKER_HOST
[[ $(docker context inspect --format '{{.Endpoints.docker.Host}}') == unix:///var/run/docker.sock ]] || exit 1
sha256sum --status -c sources.sha256
revision=$(cat revision)
tag=$(cat version)
[[ "$revision" =~ ^[a-f0-9]{64}$ && "$tag" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
[[ $(gzip -dc server.tar.gz | sha256sum | cut -d' ' -f1) == "$revision" ]] || exit 1
for service in engine browser; do
  target="myclaw-easy-$service:$tag"
  file=$service
  if [[ "$service" = engine ]]; then file=my-claw; fi
  if docker image inspect "$target" >/dev/null 2>&1; then
    [[ $(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$target") == "$revision" ]] ||
      { echo "An existing image has a different revision. Refusing to overwrite." >&2; exit 1; }
    continue
  fi
  docker build --label "org.opencontainers.image.revision=$revision" --tag "$target" \
    --file "packaging/compose/$file.Dockerfile" - <server.tar.gz
done
