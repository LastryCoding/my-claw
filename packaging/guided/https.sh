#!/usr/bin/env bash
# Standalone HTTPS for a single dedicated Linux VPS.
set -euo pipefail
set +x
umask 077
export LC_ALL=C

die() { printf 'HTTPS: %s\n' "$*" >&2; exit 1; }
usage() { echo 'bash https.sh plan|apply|status|renew|uninstall --host HOST [--root /opt/myclaw-easy] [--port 18080] [--yes]'; }
action=${1:-}
case "$action" in
  -h|--help) usage; exit 0 ;;
  plan|apply|status|renew|uninstall) shift ;;
  *) usage >&2; exit 2 ;;
esac
host='' root=/opt/myclaw-easy port=18080 yes=no owner=''
while (($#)); do
  case "$1" in
    --host|--root|--port)
      (($# >= 2)) || die "Missing value for $1."
      case "$1" in
        --host) host=${2,,} ;;
        --root) root=$2 ;;
        --port) port=$2 ;;
      esac
      shift 2 ;;
    --yes) yes=yes; shift ;;
    *) die 'Unknown option.' ;;
  esac
done
[[ "$root" =~ ^(/\.?[a-zA-Z0-9_][a-zA-Z0-9_.-]*)+$ ]] || die 'Expected a simple absolute path.'
[[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && ((port >= 1024 && port <= 65535)) || die 'Invalid engine port.'
[[ "$host" =~ ^[a-z0-9.-]{3,253}$ && "$host" == *.* && "$host" != *. ]] || die 'Expected IPv4 or hostname without protocol, path or port.'
IFS=. read -ra labels <<< "$host"
if [[ "$host" =~ ^[0-9.]+$ ]]; then
  ((${#labels[@]} == 4)) || die 'Invalid IPv4.'
  for n in "${labels[@]}"; do
    [[ "$n" =~ ^(0|[1-9][0-9]{0,2})$ ]] && ((n <= 255)) || die 'Invalid IPv4.'
  done
  case "$host" in
    0.*|10.*|127.*|169.254.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|192.168.*|192.0.0.*|192.88.99.*|198.1[89].*)
      die 'Public IPv4 required.' ;;
    192.0.2.*|198.51.100.*|203.0.113.*) [[ "$action" == plan ]] || die 'Reserved documentation address.' ;;
  esac
  ((labels[0] < 224 && !(labels[0] == 100 && labels[1] >= 64 && labels[1] <= 127))) || die 'Public IPv4 required.'
  identifier=(--ip-address "$host" --preferred-profile shortlived)
else
  for label in "${labels[@]}"; do
    [[ "$label" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || die 'Invalid hostname.'
  done
  [[ "${labels[-1]}" =~ ^[a-z][a-z0-9-]+$ ]] || die 'Invalid hostname.'
  case "$host" in
    *.localhost|*.local|*.internal|*.invalid|*.test|*.example|example.com|*.example.com|example.org|*.example.org|example.net|*.example.net)
      [[ "$action" == plan ]] || die 'Reserved domain.' ;;
  esac
  identifier=(-d "$host")
fi

state="$root-https"
proxy=myclaw-easy-https acme=myclaw-easy-acme bootstrap=myclaw-easy-challenge
nginx_image=nginx:1.30.9-alpine certbot_image=certbot/certbot:v5.12.1
if [[ "$action" == plan ]]; then
  printf '%s\n' \
    "Offline preview. Dedicated IPv4 Linux VPS." \
    "https://$host -> 127.0.0.1:$port (HTTP + WebSocket)" \
    "Docker $proxy ($nginx_image) on 80 for ACME only and 443 for HTTPS." \
    "Docker $acme ($certbot_image) runs certonly --webroot ${identifier[*]}, every six hours." \
    "Private state in $state. Apply checks the engine and conflicting services." \
    "apply --yes accepts the terms of Let's Encrypt. The proxy does not manage firewall rules."
  exit
fi
[[ "$action" == status || "$yes" == yes ]] || die 'Confirm with --yes.'
[[ "$(uname -s)" == Linux && "$(id -u)" == 0 ]] || die 'Linux and root access required.'
for cmd in docker stat realpath flock; do command -v "$cmd" >/dev/null || die "Missing command $cmd"; done
# Bind mounts must refer to this host, even if a remote context is selected.
local_docker() { docker --host unix:///var/run/docker.sock "$@"; }
[[ "$(realpath -m "$state")" == "$state" ]] || die 'Unexpected symlink.'
parent=$(dirname "$state")
perms=$(stat -c '%u:%a' "$parent")
[[ "$perms" =~ ^0:([0-7]{3,4})$ ]] && (( (8#${BASH_REMATCH[1]} & 022) == 0 )) || die 'Unsafe parent directory.'
exec 9<"$parent"
flock -n 9 || die 'Another operation is in progress.'
if [[ -e "$state" ]]; then
  [[ -d "$state" && "$(stat -c '%u:%a' "$state")" == 0:700 && -f "$state/identity" && ! -L "$state/identity" ]] ||
    die 'Unknown or unsafe HTTPS state directory.'
  read -r schema owner original endpoint extra < "$state/identity"
  [[ "$schema" == easy-tls-v1 && "$owner" =~ ^[a-f0-9]{32}$ && "$host" == "$original" && "$port" == "$endpoint" && -z "$extra" ]] ||
    die 'HTTPS identity mismatch.'
elif [[ "$action" != apply ]]; then
  echo 'No HTTPS installation.'
  [[ "$action" == uninstall ]] && exit 0
  exit 3
fi

probe() {
  local url=$1 path=$2 expected=$3 result
  shift 3
  result=$(curl -q --noproxy '*' -s --max-time 5 -o /dev/null -w '%{http_code}' "$@" "$url$path") || return 1
  [[ "$result" == "$expected" ]]
}
wait_for() {
  local i
  for ((i=0;i<20;i++)); do
    if "$@"; then return 0; fi
    sleep 1
  done
  return 1
}
check_tls() {
  probe "https://$host" /pair 200 --connect-to "$host:443:127.0.0.1:443" &&
    probe "https://$host" /health 401 --connect-to "$host:443:127.0.0.1:443"
}
require_engine() {
  [[ "$(realpath -m "$root")" == "$root" && -f "$root/manifest" && ! -L "$root/manifest" ]] || die 'Missing engine installation.'
  local installed engine bindings
  exec 8<"$root"
  flock -n 8 || die 'Engine operation in progress.'
  installed=$(python3 -I -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as file:
    m = json.load(file)
if (m["schema"], m["host"], m["port"], m["phase"]) == (1, sys.argv[2], int(sys.argv[3]), "ready"):
    print(m["owner"])
' "$root/manifest" "$host" "$port" 2>/dev/null) || die 'Unexpected engine manifest.'
  [[ "$installed" =~ ^[a-f0-9]{32}$ && "${owner:-$installed}" == "$installed" ]] || die 'Engine owner mismatch.'
  owner=$installed
  engine=$(local_docker ps --no-trunc -q --filter label=com.docker.compose.project=myclaw-easy \
    --filter label=com.docker.compose.service=my-claw --filter "label=fr.myclaw.easy.owner=$owner")
  [[ "$engine" =~ ^[a-f0-9]{64}$ ]] || die 'One running engine required.'
  bindings=$(local_docker port "$engine" 8080/tcp)
  [[ "$bindings" == "127.0.0.1:$port" ]] || die 'Engine must bind to loopback only.'
  probe "http://127.0.0.1:$port" /pair 200 && probe "http://127.0.0.1:$port" /health 401 || die 'Unexpected engine health response.'
}

# Resolve all reserved names before any mutation. Destructive operations use
# full IDs and require the saved owner and exact role even on partial installs.
declare -A ids=()
for name in "$bootstrap" "$proxy" "$acme"; do
  id=$(local_docker ps -aq --no-trunc --filter "name=^/$name$")
  [[ -n "$id" ]] || continue
  [[ -n "${owner:-}" && "$id" =~ ^[a-f0-9]{64}$ ]] || die "Docker conflict with $name."
  identity=$(local_docker inspect -f '{{index .Config.Labels "fr.myclaw.easy.owner"}}:{{index .Config.Labels "fr.myclaw.easy.tls"}}' "$id")
  [[ "$identity" == "$owner:$name" ]] || die "Unrecognized container $name."
  ids[$name]=$id
done
if [[ "$action" == uninstall ]]; then
  for name in "$acme" "$proxy" "$bootstrap"; do
    if [[ -n "${ids[$name]:-}" ]]; then local_docker rm -f "${ids[$name]}" >/dev/null; fi
  done
  echo "HTTPS stopped. Certificates and state retained in $state."
  exit
fi
if [[ "$action" == apply || "$action" == status ]]; then require_engine; fi
# A power loss can strand the challenge server, or interrupt launch between
# proxy and renewer. Rebuild only the single orphan verified above by owner and ID.
if [[ "$action" == apply && "${#ids[@]}" == 1 ]]; then
  for name in "${!ids[@]}"; do
    local_docker rm -f "${ids[$name]}" >/dev/null
    unset 'ids[$name]'
  done
fi
if [[ "$action" != apply || "${#ids[@]}" != 0 ]]; then
  [[ -n "${ids[$proxy]:-}" && -n "${ids[$acme]:-}" && -z "${ids[$bootstrap]:-}" ]] ||
    die 'Incomplete installation. Use uninstall then apply with the same arguments.'
  for name in "$proxy" "$acme"; do
    if [[ "$(local_docker inspect -f '{{.State.Running}}' "${ids[$name]}")" != true ]]; then
      [[ "$action" == apply ]] || die "$name stopped."
      local_docker start "${ids[$name]}" >/dev/null
    fi
  done
  if [[ "$action" == renew ]]; then
    local_docker exec "${ids[$acme]}" /bin/sh /renew.sh now >/dev/null 2>&1 || die 'Certbot check failed.'
    local_docker exec "${ids[$proxy]}" nginx -t >/dev/null 2>&1 || die 'Nginx check failed.'
    local_docker kill --signal HUP "${ids[$proxy]}" >/dev/null
    echo 'Renewal checked. Reload requested.'
  else
    local_docker exec "${ids[$acme]}" test ! -f /tmp/renew-failed || die 'Last Certbot check failed.'
    wait_for check_tls || die 'Local TLS check failed.'
    echo "Local HTTPS check passed for https://$host."
  fi
  exit
fi

listeners=$(ss -H -ltn '( sport = :80 or sport = :443 )') || die 'Cannot inspect ports.'
published=$(local_docker ps --format '{{.Ports}}')
[[ -z "$listeners" && ! "$published" =~ :(80|443)-\> ]] || die 'TCP 80 or 443 already in use.'
if pgrep -x 'nginx|apache2|httpd|caddy|traefik|haproxy' >/dev/null; then
  die 'Existing proxy or web server.'
else
  [[ "$?" == 1 ]] || die 'Could not inspect existing proxies.'
fi
assets=$(cd "$(dirname "${BASH_SOURCE[0]}")/https" && pwd -P)
if [[ ! -e "$state" ]]; then
  mkdir -m 700 "$state"
  printf 'easy-tls-v1 %s %s %s\n' "$owner" "$host" "$port" > "$state/identity"
fi
mkdir -p "$state/letsencrypt" "$state/webroot"
chmod 755 "$state/webroot"
sed -e "s/@HOST@/$host/g" -e "s/@PORT@/$port/g" "$assets/nginx.conf" > "$state/nginx.conf"
sed '/# HTTPS-BEGIN/,/# HTTPS-END/d' "$state/nginx.conf" > "$state/challenge.conf"
cp "$assets"/{renew,proxy}.sh "$state/"

# Only containers created in this attempt can be rolled back.
cleanup() {
  local name
  for name in "$acme" "$proxy" "$bootstrap"; do
    if [[ -n "${ids[$name]:-}" ]]; then local_docker rm -f "${ids[$name]}" >/dev/null || :; fi
  done
}
trap cleanup EXIT
trap 'exit 1' INT TERM
common=(--label "fr.myclaw.easy.owner=$owner" --security-opt no-new-privileges --log-driver none)
start_service() {
  local name=$1 id
  shift
  id=$(local_docker create --name "$name" --label "fr.myclaw.easy.tls=$name" "${common[@]}" "$@")
  [[ "$id" =~ ^[a-f0-9]{64}$ ]] || die "Could not create $name."
  ids[$name]=$id
  local_docker start "$id" >/dev/null
}
nginx=(--network host --read-only --tmpfs /tmp:rw,nosuid,nodev,size=64m
       --cap-drop ALL --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID --cap-add CHOWN
       -v "$state/webroot:/var/www/acme:ro")
certbot=(-v "$state/letsencrypt:/etc/letsencrypt" -v "$state/webroot:/var/www/acme"
         --tmpfs /var/lib/letsencrypt --tmpfs /tmp:rw,nosuid,nodev,size=64m)
start_service "$bootstrap" "${nginx[@]}" -v "$state/challenge.conf:/etc/nginx/nginx.conf:ro" \
  --entrypoint nginx "$nginx_image" -g 'daemon off;'
wait_for probe http://127.0.0.1 / 404 -H "Host: $host" || die 'ACME bootstrap failed.'
echo "Requesting certificate for $host."
local_docker run --rm "${common[@]}" "${certbot[@]}" "$certbot_image" certonly \
  --non-interactive --agree-tos --keep-until-expiring --cert-name myclaw-easy \
  --webroot -w /var/www/acme --logs-dir /tmp/logs --work-dir /tmp/work "${identifier[@]}" \
  >/dev/null 2>&1 || die 'Issuance failed. Check DNS, TCP 80 reachability, image and ACME limits.'
local_docker rm -f "${ids[$bootstrap]}" >/dev/null
unset 'ids[$bootstrap]'
for part in live archive; do
  [[ -d "$state/letsencrypt/$part" ]] || die 'Missing certificate.'
  nginx+=(-v "$state/letsencrypt/$part:/etc/letsencrypt/$part:ro")
done
start_service "$proxy" "${nginx[@]}" --restart unless-stopped \
  -v "$state/nginx.conf:/etc/nginx/nginx.conf:ro" -v "$state/proxy.sh:/proxy.sh:ro" \
  --entrypoint /bin/sh "$nginx_image" /proxy.sh
wait_for check_tls || die 'Local TLS check failed. The certificate must be valid for this host.'
start_service "$acme" "${certbot[@]}" --restart unless-stopped \
  -v "$state/renew.sh:/renew.sh:ro" --entrypoint /bin/sh "$certbot_image" /renew.sh
local_docker exec "${ids[$acme]}" test -r /renew.sh || die 'Renewal service unavailable.'
trap - EXIT INT TERM
echo "Local HTTPS check passed for https://$host. Renewal configured."
