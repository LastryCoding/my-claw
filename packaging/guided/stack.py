"""Inspect and own exactly one local Compose project. Never trust a name alone."""

import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time

PROJECT = "myclaw-easy"
OWNER = "fr.myclaw.easy.owner"
CP = "com.docker.compose."
NETWORK = PROJECT + "_default"
VOLUMES = {"home": "/home/claw", "tmp": "/tmp"}
SERVICES = {"my-claw": "engine", "browser": "browser"}


class Refused(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def valid_host(host):
    if not isinstance(host, str) or not (1 <= len(host) <= 253):
        return False
    if re.fullmatch(r"[0-9.]+", host):
        try:
            return str(ipaddress.IPv4Address(host)) == host
        except ValueError:
            return False
    return all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
               for label in host.split("."))


def docker(*args, timeout=60):
    # Never relay docker exec output or daemon diagnostics. Setup also prints a QR and code.
    result = subprocess.run(["docker", *args], stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=timeout, encoding="utf-8", errors="replace")
    require(result.returncode == 0, "Docker failed during " + args[0] + ". Check prerequisites and resources.")
    return result.stdout.strip()


def inspect(kind, name):
    return json.loads(docker(kind, "inspect", name))[0]


def check_daemon():
    require(not os.getenv("DOCKER_HOST"), "Use a local Docker context without DOCKER_HOST.")
    for key in list(os.environ):
        if key.startswith("COMPOSE_"):
            del os.environ[key]
    os.environ["COMPOSE_DISABLE_ENV_FILE"] = "1"
    context = json.loads(docker("context", "inspect"))[0]
    endpoint = context["Endpoints"]["docker"]["Host"]
    require(endpoint.startswith(("unix:///", "npipe:////./pipe/")), "Only a local Docker engine is supported.")
    os.environ.pop("DOCKER_CONTEXT", None)
    os.environ["DOCKER_HOST"] = endpoint
    require(docker("info", "--format", "{{.OSType}}/{{.Architecture}}") in ("linux/x86_64", "linux/amd64"),
            "Docker must target Linux x86_64.")
    docker("compose", "version")


def atomic(path, value):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".writing-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
            json.dump(value, out, ensure_ascii=False, indent=2, sort_keys=True)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def secure(path):
    require(not path.is_symlink(), "Symlink in the state directory.")
    if os.name == "posix":
        st = path.stat()
        require(st.st_uid == os.geteuid() and st.st_mode & 0o077 == 0,
                "Unexpected permissions. Use a private 0700 directory and 0600 files.")


def prepare_root(root, create):
    require(root.is_absolute() and root != root.parent and root.resolve() == root,
            "Use an absolute, dedicated directory with no traversal or symlinks.")
    if create:
        # Exclusive creation after all read-only checks. Never adopt a concurrently created directory.
        root.mkdir(mode=0o700)
    if not root.exists():
        return
    secure(root)
    require(root.is_dir(), "Invalid state directory.")
    if os.name == "posix":
        import fcntl
        # A directory lock survives atomic replacement of the manifest.
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    for path in root.iterdir():
        require(path.name in ("compose.yaml", "manifest") and path.is_file(), "Directory is not dedicated to MyClaw.")
        secure(path)


def image_name(service, tag):
    return PROJECT + "-" + SERVICES[service] + ":" + tag


def images(tag, revision, allow_missing):
    refs = {}
    for service in SERVICES:
        name = image_name(service, tag)
        if allow_missing and not docker("image", "ls", "-q", name):
            continue
        info = inspect("image", name)
        config = info["Config"]
        require(info["Os"] == "linux" and info["Architecture"] == "amd64" and
                config["User"] == "claw" and not config.get("Volumes") and
                (config.get("Labels") or {}).get("org.opencontainers.image.revision") == revision and
                re.fullmatch("sha256:[0-9a-f]{64}", info["Id"]), "Unexpected image " + name)
        refs[service] = info["Id"]
    return refs


# The upstream entrypoint seeds the Compose endpoints. Seed the same fields here to additionally
# trust exactly the local bridge gateway for forwarded HTTPS headers, even after reinstallation.
ENGINE = r'''umask 077
dir="$$HOME/.my-claw"
mkdir -p "$$dir"
cfg="$$dir/config.json"
t=$$(mktemp "$$dir/config.XXXXXXXX")
if [ ! -e "$$cfg" ]; then
  jq '.browser.sidecarUrl="http://browser:9223" | .browser.display="browser:99" |
      .browser.novncUrl="http://localhost:6080/vnc.html?autoconnect=1" | .browser.units=[] |
      .channels["my-claw-app"].web.trustedProxies=[env.EASY_GATEWAY]' /app/etc/config.json > "$$t"
elif ! jq -e '.channels["my-claw-app"].web.trustedProxies == [env.EASY_GATEWAY]' "$$cfg" >/dev/null; then
  jq -e '.channels["my-claw-app"].web.trustedProxies=[env.EASY_GATEWAY]' "$$cfg" > "$$t"
else
  rm -f "$$t"
fi
if [ -e "$$t" ]; then test -s "$$t" && mv -fT "$$t" "$$cfg" || exit 1; fi
exec /app/packaging/my-claw-entrypoint.sh'''

# The browser is the only Chromium instance using this private volume. A Docker
# container re-creation changes the hostname and may strand Chromium's symlinks.
BROWSER = r'''profile="$$HOME/.config/chromium"
for item in SingletonLock SingletonCookie SingletonSocket; do
  if [ -L "$$profile/$$item" ]; then unlink "$$profile/$$item"; fi
done
exec /app/packaging/browser-entrypoint.sh'''


def volume_name(s, key):
    # A replacement version gets a fresh copy. The old volume is never exposed to a migration.
    return PROJECT + "_" + key + (s.get("suffix", "") if s else "")


def stack(state):
    labels = {OWNER: state["owner"]}
    common = dict(labels=labels, user="1000:1000", read_only=True, cap_drop=["ALL"],
                  restart="unless-stopped", security_opt=["no-new-privileges:true"],
                  pull_policy="never", logging={"driver": "local", "options": {"max-size": "5m", "max-file": "2"}},
                  volumes=[name + ":" + mount for name, mount in VOLUMES.items()])
    services = {key: dict(common, image=image_name(key, state["tag"]), container_name=PROJECT + "-" + key)
                for key in SERVICES}
    services["browser"].update(cpus=1.5, mem_limit="2g", memswap_limit="2g", pids_limit=384, shm_size="512m",
                               entrypoint=["tini", "--", "/bin/sh", "-eu", "-c", BROWSER])
    services["my-claw"].update(cpus=1.0, mem_limit="1536m", memswap_limit="1536m", pids_limit=192,
                               depends_on=["browser"], ports=["127.0.0.1:%s:8080" % state["port"]],
                               environment={"MYCLAW_PUBLIC_URL": "https://" + state["host"],
                                            "EASY_GATEWAY": state["gateway"]},
                               entrypoint=["tini", "--", "/bin/sh", "-eu", "-c", ENGINE])
    return {"name": PROJECT, "services": services,
            "volumes": {v: {"external": True, "name": volume_name(state, v)} for v in VOLUMES},
            "networks": {"default": {"external": True, "name": NETWORK}}}


def load(root):
    path = root / "manifest"
    if not path.exists():
        require(not (root / "compose.yaml").exists(), "Missing state manifest.")
        return None
    s = json.loads(path.read_text(encoding="utf-8"))
    require(s["schema"] == 1 and valid_host(s["host"]) and type(s["port"]) is int and
            1024 <= s["port"] <= 65535 and re.fullmatch("[0-9a-f]{32}", s["owner"]) and
            re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", s["tag"]) and
            all(re.fullmatch("sha256:[0-9a-f]{64}", s["images"][k]) for k in SERVICES) and
            re.fullmatch("(?:_[a-f0-9]{16})?", s.get("suffix", "")) and
            s["phase"] in ("new", "ready", "removed", "restoring"), "Invalid state manifest.")
    cp = root / "compose.yaml"
    if cp.exists():
        actual = json.loads(cp.read_text(encoding="utf-8"))
        # During a switch the manifest is written first, then Compose. No new container may
        # start from an old Compose file. A retry regenerates the pair from recorded state.
        require(actual == stack(s) or (s.get("replacing") and actual == stack(s["replacing"])),
                "Modified Compose configuration.")
    else:
        require(s["phase"] == "new", "Missing Compose configuration.")
    return s


def inventory(s):
    """Fail closed before operating on any component, including stopped and orphan containers."""
    owner = s and s["owner"]
    def ours(obj):
        return owner and (obj.get("Labels") or {}).get(OWNER) == owner
    reason = "Docker resource conflict. Refusing to take over another project."
    gateway = net_id = None
    active = set()
    if docker("network", "ls", "-q", "--filter", "name=^" + NETWORK + "$"):
        net = inspect("network", NETWORK)
        require(ours(net) and net["Name"] == NETWORK and net["Driver"] == "bridge" and not net.get("Options"), reason)
        net_id = net["Id"]
        gateway = str(ipaddress.IPv4Address(net["IPAM"]["Config"][0]["Gateway"]))
        active = set(net.get("Containers") or {})
    by_id = {}
    for flt in ("label=" + CP + "project=" + PROJECT, "name=^/" + PROJECT + "-(browser|my-claw)$"):
        ids = docker("container", "ls", "-aq", "--no-trunc", "--filter", flt).split()
        for cid in set(ids) - by_id.keys():
            c = inspect("container", cid)
            conf, h = c["Config"], c["HostConfig"]
            labels = conf.get("Labels") or {}
            name = labels.get(CP + "service")
            require(ours(conf) and labels.get(CP + "project") == PROJECT and name in SERVICES and
                    c["Name"] == "/" + PROJECT + "-" + name and c["Id"] == cid and
                    c["Image"] == s["images"][name], reason)
            mounts = {m["Name"]: m["Destination"] for m in c["Mounts"] if m["Type"] == "volume" and m["RW"]}
            networks = c["NetworkSettings"].get("Networks") or {}
            require(net_id and h["NetworkMode"] in (NETWORK, net_id) and
                    set(networks) <= {NETWORK} and
                    (not c["State"]["Running"] or networks.get(NETWORK, {}).get("NetworkID") == net_id), reason)
            ports = {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(s["port"])}]} if name == "my-claw" else {}
            require(len(c["Mounts"]) == len(VOLUMES) and
                    mounts == {volume_name(s, k): v for k, v in VOLUMES.items()} and
                    conf["User"] == "1000:1000" and not h["Privileged"] and h["ReadonlyRootfs"] and
                    h["CapDrop"] == ["ALL"] and not h.get("CapAdd") and not h.get("Devices") and
                    "no-new-privileges:true" in (h["SecurityOpt"] or []) and
                    not h.get("PublishAllPorts") and
                    (h.get("PortBindings") or {}) == ports and not h.get("PidMode") and
                    h["Memory"] > 0 and h["NanoCpus"] > 0 and h["PidsLimit"] > 0, reason)
            by_id[cid] = (name, c["State"]["Running"])
    volumes = set()
    for key in VOLUMES:
        name = volume_name(s, key)
        if docker("volume", "ls", "-q", "--filter", "name=^" + name + "$"):
            volume = inspect("volume", name)
            require(ours(volume) and volume["Driver"] == "local" and not volume.get("Options"), reason)
            users = docker("container", "ls", "-aq", "--no-trunc", "--filter", "volume=" + name).split()
            require(set(users) <= by_id.keys(), "Volume in use by another container.")
            volumes.add(key)
    require(active <= by_id.keys(), reason)
    if s and s["phase"] != "new":
        require(volumes == VOLUMES.keys(), "Missing persistent volume. Restore from backup.")
    if by_id:
        require(gateway and gateway == s["gateway"] and volumes == VOLUMES.keys(), reason)
    return dict(by_id.values()), volumes, gateway


def compose(root, *args):
    return docker("compose", "-p", PROJECT, "-f", str(root / "compose.yaml"), *args, timeout=180)


def allocate(s, keys):
    label = OWNER + "=" + s["owner"]
    for key in keys:
        name = volume_name(s, key)
        require(not docker("volume", "ls", "-q", "--filter", "name=^" + name + "$"), "Docker volume conflict.")
        docker("volume", "create", "--driver", "local", "--label", label, name)
        volume = inspect("volume", name)
        require((volume.get("Labels") or {}).get(OWNER) == s["owner"] and
                volume["Driver"] == "local" and not volume.get("Options"), "Docker volume conflict.")


def provision(root, s, volumes, gateway):
    atomic(root / "manifest", s)
    label = OWNER + "=" + s["owner"]
    allocate(s, VOLUMES.keys() - volumes)
    if not gateway:
        docker("network", "create", "--driver", "bridge", "--label", label, NETWORK)
    _, _, assigned = inventory(s)
    if s.get("gateway") and s["gateway"] != assigned:
        s["replacing"] = {k: v for k, v in s.items() if k != "replacing"}
    s["gateway"] = assigned
    atomic(root / "manifest", s)
    atomic(root / "compose.yaml", stack(s))


def can_bind(port):
    with socket.socket() as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            raise Refused("Local HTTP port in use. Choose another --port.")


def healthy(root, s, wait):
    deadline = time.monotonic() + (90 if wait else 0)
    while True:
        try:
            # /pair answers 404 when pairing is switched off (docs/web-pairing.md): the guide
            # must not read that as a dead engine.
            for path, codes in (("/health", {401}), ("/pair", {200, 404})):
                conn = http.client.HTTPConnection("127.0.0.1", s["port"], timeout=3)
                try:
                    conn.request("GET", path)
                    require(conn.getresponse().status in codes, "Unexpected HTTP response.")
                finally:
                    conn.close()
            compose(root, "exec", "-T", "my-claw", "sh", "-ec",
                    """curl -fsS --noproxy '*' --max-time 3 http://browser:9223/tabs | jq -e '(.tabs | type) == "array"' >/dev/null""")
            return
        except (OSError, http.client.HTTPException, Refused):
            require(time.monotonic() < deadline, "Engine or browser unavailable. Check status.")
            time.sleep(2)


def activate(root, s):
    compose(root, "up", "-d", "--no-build", "--pull", "never", "--no-recreate")
    running, _, _ = inventory(s)
    require(running.keys() == SERVICES.keys() and all(running.values()), "Incomplete startup.")
    healthy(root, s, True)
    s["phase"] = "ready"
    s.pop("replacing", None)
    atomic(root / "manifest", s)
    print("MyClaw ready on 127.0.0.1:%d. Browser ready. Check HTTPS separately." % s["port"])
