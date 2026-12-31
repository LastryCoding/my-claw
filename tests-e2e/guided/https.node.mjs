import {test as nodeTest} from 'node:test';
import {tmpdir} from 'node:os';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

const test = process.env.GUIDED_E2E === '1' ? nodeTest : nodeTest.skip;
const guided = fileURLToPath(new URL('../../packaging/guided', import.meta.url)).replaceAll('\\', '/');
const bash = process.platform === 'win32' ? join(process.env.ProgramFiles, 'Git/bin/bash.exe') : 'bash';
const owner = 'a'.repeat(32);
const ids = {engine: '1'.repeat(64), challenge: '2'.repeat(64), proxy: '3'.repeat(64), acme: '4'.repeat(64)};

// Every system/network operation is a shell function. Only the sandbox files
// below are real. No Docker daemon, DNS lookup, certificate or public listener.
const simulation = String.raw`
set -eu
uname() { echo Linux; }
id() { echo 0; }
stat() { echo 0:700; }
flock() { :; }
sleep() { :; }
ss() { if [[ $scenario == busy ]]; then echo 'LISTEN 0 128 *:443'; fi; }
pgrep() { [[ $scenario == caddy ]]; }
python3() { echo "$OWNER"; }
curl() {
  echo "curl $*" >> calls
  case "$*" in
    *https://*) [[ $scenario != bad_tls && "$*" == *:443:127.0.0.1:443* ]] || return 1 ;;
  esac
  case "$*" in
    */health) echo 401 ;;
    */pair) if [[ $scenario == nopairing ]]; then echo 404; else echo 200; fi ;;
    */) echo 404 ;;
    *) return 1 ;;
  esac
}
docker() {
  [[ $1 == --host && $2 == unix:///var/run/docker.sock ]] || return 99
  shift 2
  echo "docker $*" >> calls
  case "$*" in
    'ps -aq '*)
      case "$scenario $*" in
        proxy_only*myclaw-easy-https*) echo "$PROXY" ;;
        interrupted*myclaw-easy-challenge*) echo "$CHALLENGE" ;;
        installed*myclaw-easy-https*|nopairing*myclaw-easy-https*|foreign*myclaw-easy-https*) echo "$PROXY" ;;
        installed*myclaw-easy-acme*|nopairing*myclaw-easy-acme*|foreign*myclaw-easy-acme*) echo "$ACME" ;;
      esac ;;
    'ps --no-trunc -q '*) [[ "$*" == *"label=fr.myclaw.easy.owner=$OWNER"* ]] && echo "$ENGINE" ;;
    'ps --format '*) if [[ $scenario == published ]]; then echo '0.0.0.0:80->8080/tcp'; fi ;;
    'port '*) [[ $scenario == exposed ]] && echo '0.0.0.0:18080' || echo "127.0.0.1:$PORT" ;;
    'inspect '*Running*) echo true ;;
    'inspect '*)
      if [[ $scenario == foreign && "$*" == *"$ACME" ]]; then echo foreign
      elif [[ "$*" == *"$CHALLENGE" ]]; then echo "$OWNER:myclaw-easy-challenge"
      elif [[ "$*" == *"$PROXY" ]]; then echo "$OWNER:myclaw-easy-https"
      else echo "$OWNER:myclaw-easy-acme"; fi ;;
    'create --name myclaw-easy-challenge '*) echo "$CHALLENGE" ;;
    'create --name myclaw-easy-https '*) echo "$PROXY" ;;
    'create --name myclaw-easy-acme '*) echo "$ACME" ;;
    'run --rm '*certonly*)
      echo 'SIMULATED-SECRET' >&2
      [[ $scenario != refused ]] || return 42
      mkdir -p instance-https/letsencrypt/{live,archive} ;;
    'start '*|'exec '*|'kill '*|'rm '*) : ;;
    *) echo "Unexpected Docker call: $*" >&2; return 99 ;;
  esac
}
source "$GUIDED/https.sh" "$@" --root "$(pwd -P)/instance" --port "$PORT"
`;

function fixture(t) {
  const cwd = mkdtempSync(join(tmpdir(), 'myclaw-guided-tls-'));
  t.after(() => rmSync(cwd, {force: true, recursive: true}));
  const state = join(cwd, 'instance-https');
  mkdirSync(join(cwd, 'instance'));
  writeFileSync(join(cwd, 'instance/manifest'), '{}');
  const read = file => readFileSync(join(state, file), 'utf8');
  function run(action, {host = 'demo.myclaw.fr', scenario = 'new', port = '18080', yes = true, ok = true} = {}) {
    writeFileSync(join(cwd, 'calls'), '');
    const args = ['--noprofile', '--norc', '-c', simulation, 'tls-test', action, '--host', host];
    if (yes) args.push('--yes');
    const result = spawnSync(bash, args, {
      cwd, encoding: 'utf8', timeout: 30_000, windowsHide: true,
      env: {...process.env, BASH_ENV: '', GUIDED: guided, scenario, OWNER: owner, PROXY: ids.proxy,
        ACME: ids.acme, CHALLENGE: ids.challenge, ENGINE: ids.engine, PORT: port},
    });
    if (result.error) throw result.error;
    const output = result.stdout + result.stderr;
    assert.equal(result.status === 0, ok, output);
    assert.doesNotMatch(output, /SIMULATED-SECRET/);
    const calls = readFileSync(join(cwd, 'calls'), 'utf8');
    assert.doesNotMatch(calls, /-v [^ ]*docker\.sock|docker (?:rm|kill|start) .*1{64}|--privileged|--insecure/);
    return {output, calls};
  }
  return {state, run, read};
}

test('offline plan supports a DNS name or IPv4, validates parameters and requires explicit consent', t => {
  const {run, state} = fixture(t);
  const domain = run('plan', {yes:false});
  assert.equal(domain.calls, '');
  assert.match(domain.output, /--webroot -d demo\.myclaw\.fr/);
  const ip = run('plan', {host: '203.0.113.42'});
  assert.match(ip.output, /--ip-address 203\.0\.113\.42 --preferred-profile shortlived/);
  for (const host of ['127.0.0.1','10.2.3.4','100.95.0.1','256.0.0.1','1..2.3','a.test;echo','https://a.fr','bad-.fr']) {
    assert.equal(run('plan', {host, ok:false}).calls, '');
  }
  for (const action of ['apply', 'renew', 'uninstall']) {
    assert.equal(run(action, {ok:false, yes:false}).calls, '');
  }
  assert.equal(existsSync(state), false);
});

test('refuses a busy port, published Docker port, existing proxy, foreign name or unsafe backend before changes', t => {
  const {run, state} = fixture(t);
  for (const scenario of ['busy', 'published', 'caddy', 'foreign', 'exposed']) {
    const {calls, output} = run('apply', {scenario, ok:false});
    assert.match(output, /TCP 80 or 443|proxy or web server|Docker conflict|loopback only/);
    assert.doesNotMatch(calls, /docker (create|start|run|rm|kill)/);
    assert.equal(existsSync(state), false);
  }
});

test('IP bootstrap uses webroot only, validates TLS, isolates keys and overrides forwarding headers', t => {
  const {run, read} = fixture(t);
  const {calls} = run('apply', {host:'51.100.11.20', port:'18081'});
  assert.match(calls, /certbot\/certbot:v5\.12\.1 certonly .*--webroot .*--ip-address 51\.100\.11\.20 --preferred-profile shortlived/);
  assert.match(calls, /--connect-to 51\.100\.11\.20:443:127\.0\.0\.1:443/);
  const proxy = calls.split('\n').find(line => line.includes('create --name myclaw-easy-https'));
  assert.match(proxy, /--log-driver none .*--network host --read-only/);
  assert.doesNotMatch(proxy, /letsencrypt:\/etc\/letsencrypt/);
  assert.doesNotMatch(read('challenge.conf'), /listen 443|proxy_pass/);
  const nginx = read('nginx.conf');
  assert.match(nginx, /proxy_pass http:\/\/127\.0\.0\.1:18081;/);
  for (const item of ['Upgrade $http_upgrade', 'Connection $connection_upgrade', 'Host 51.100.11.20',
    'X-Forwarded-For $remote_addr', 'X-Forwarded-Host 51.100.11.20', 'X-Forwarded-Proto https']) {
    assert.ok(nginx.includes('proxy_set_header ' + item + ';'));
  }
  assert.match(nginx, /access_log off/);
  assert.match(read('renew.sh'), /sleep 21600/);
  assert.match(read('proxy.sh'), /nginx -t && kill -HUP 1/);
});

test('only apply can recover an interrupted challenge belonging to this installation', t => {
  const {run} = fixture(t);
  assert.doesNotMatch(run('apply',{scenario:'interrupted',ok:false}).calls, /docker rm /);
  run('apply',{scenario:'refused',ok:false});
  assert.doesNotMatch(run('status',{scenario:'interrupted',ok:false}).calls, /docker rm /);
  const {calls} = run('apply',{scenario:'interrupted'});
  assert.deepEqual(calls.match(/docker rm .*/g), Array(2).fill('docker rm -f ' + ids.challenge));
  assert.ok(calls.indexOf('docker rm ') < calls.indexOf('docker create '));
  const partial = run('apply',{scenario:'proxy_only'});
  assert.deepEqual(partial.calls.match(/docker rm .*/g), ['docker rm -f ' + ids.proxy, 'docker rm -f ' + ids.challenge]);
});

test('a failed issuance or TLS probe rolls back only newly created containers', t => {
  const {run, read} = fixture(t);
  const denied = run('apply', {scenario:'refused', ok:false});
  assert.match(denied.calls, /certonly .* -d demo\.myclaw\.fr/);
  assert.deepEqual(denied.calls.match(/docker rm .*/g), ['docker rm -f ' + ids.challenge]);
  const invalid = run('apply', {scenario:'bad_tls', ok:false});
  assert.deepEqual(invalid.calls.match(/docker rm .*/g), ['docker rm -f ' + ids.challenge, 'docker rm -f ' + ids.proxy]);
  assert.match(read('identity'), /easy-tls-v1/);
});

test('pairing switched off still reads as a healthy engine', t => {
  const {run} = fixture(t);
  run('apply');
  const {calls} = run('status', {scenario:'nopairing'});
  assert.doesNotMatch(calls, /\/pair/);
  assert.match(calls, /curl .*--connect-to demo\.myclaw\.fr:443:127\.0\.0\.1:443 https:\/\/demo\.myclaw\.fr\/health/);
});

test('idempotence, manual renewal and scoped removal keep the certificate directory', t => {
  const {run, read, state} = fixture(t);
  run('apply');
  for (const action of ['apply', 'status']) {
    const {calls} = run(action, {scenario:'installed'});
    assert.doesNotMatch(calls, /docker (create|start|run|rm|kill)/);
  }
  const manual = run('renew', {scenario:'installed'});
  assert.ok(manual.calls.includes('docker exec ' + ids.acme + ' /bin/sh /renew.sh now'));
  assert.ok(manual.calls.includes('docker kill --signal HUP ' + ids.proxy));
  for (const extra of [{scenario:'foreign'}, {scenario:'installed', host:'other.myclaw.fr'}]) {
    const {calls} = run('uninstall', {...extra, ok:false});
    assert.doesNotMatch(calls, /docker rm /);
  }
  const removed = run('uninstall', {scenario:'installed'});
  assert.deepEqual(removed.calls.match(/docker rm .*/g), ['docker rm -f ' + ids.acme, 'docker rm -f ' + ids.proxy]);
  assert.match(read('identity'), /easy-tls-v1/);
  assert.ok(existsSync(join(state, 'letsencrypt/live')));
});
