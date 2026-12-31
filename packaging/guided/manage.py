"""Opt-in management of one dedicated host. Never imported by the agent."""
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time

ROOT = Path("/opt/myclaw-easy")
TOOLS = Path("/opt/myclaw-easy-tools/current")
STATE = Path("/var/lib/myclaw-guided")
UNIT = Path("/etc/systemd/system")
OWNER = "myclaw-admin"
HOME = Path("/home") / OWNER
KEYS = HOME / ".ssh/authorized_keys"
SUDO = Path("/etc/sudoers.d/myclaw-guided")
GATE = Path("/usr/local/sbin/myclaw-guided")
SSH = Path("/etc/ssh/sshd_config.d/00-myclaw-guided.conf")
APT = Path("/etc/apt/apt.conf.d/52myclaw-guided")
BACKUPS = Path("/var/backups/myclaw-guided")
PENDING = "myclaw-rollback"
DAILY = "myclaw-backup"
FILTER = "myclaw-firewall"
PHONE = ("probe", "confirm", "status", "backup", "restart", "renew")
MANAGER = f"/usr/bin/python3 -I {TOOLS}/manage.py"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "LC_ALL": "C",
       "DEBIAN_FRONTEND": "noninteractive"}


class Refused(Exception):
    pass


def require(condition):
    if not condition:
        raise Refused()


def run(*args, data="", timeout=90, optional=False):
    result = subprocess.run(args, input=data, capture_output=True, timeout=timeout, text=True, env=ENV)
    if optional:
        return result.returncode == 0
    require(result.returncode == 0)
    return result.stdout.strip()


def create(path, content, mode=0o600):
    with path.open("x", encoding="utf-8") as file:
        file.write(content)
        file.flush()
        os.fchmod(file.fileno(), mode)
        os.fsync(file.fileno())


def save(info):
    temp = STATE / ("tmp-" + secrets.token_hex(8))
    create(temp, json.dumps(info))
    os.replace(temp, STATE / "state")


def private(path):
    st = path.lstat()
    require(stat.S_ISDIR(st.st_mode) and path.resolve() == path and st.st_uid == 0 and not st.st_mode & 0o022)


def manifest():
    private(ROOT)
    data = json.loads((ROOT / "manifest").read_text())
    require(data["schema"] == 1 and data["phase"] == "ready" and data["port"] == 18080)
    require(re.fullmatch(r"[a-f0-9]{32}", data["owner"]))
    return data


def check_key(value):
    # No key options, second line or user-supplied forced command.
    require(re.fullmatch(r"ssh-rsa [A-Za-z0-9+/]{400,1024}={0,2}", value))
    summary = run("ssh-keygen", "-lf", "-", data=value + "\n")
    require(int(summary.split()[0]) >= 3072 and summary.endswith("(RSA)"))


def rules(port):
    require(type(port) is int and 0 < port < 65536 and port not in (80, 443, 18080))
    # Never flush existing tables or interfere with Docker forwarding. Local services
    # are separately bound to loopback. Keep ICMP, IPv6 neighbour discovery and DHCP.
    return f"""table inet myclaw_guided {{
 chain input {{
  type filter hook input priority 5; policy drop;
  iifname "lo" accept
  ct state established,related accept
  meta l4proto {{ icmp, ipv6-icmp }} accept
  udp sport 67 udp dport 68 accept
  udp sport 547 udp dport 546 accept
  tcp dport {{ {port}, 80, 443 }} accept
 }}
}}
"""


def unit(name, action, when):
    retry = "Restart=on-failure\nRestartSec=60s\n" if action == "rollback" else ""
    return {
        UNIT / (name + ".service"):
            f"[Service]\nType=oneshot\nUMask=0077\nExecStart={MANAGER} {action}\nTimeoutStartSec=45min\n{retry}",
        UNIT / (name + ".timer"):
            f"[Timer]\n{when}\nAccuracySec=1s\n[Install]\nWantedBy=timers.target\n",
    }


def plan(port, key):
    gate = (f'#!/bin/sh\nif [ "$(id -u)" = 0 ] && [ "$SUDO_USER" = "{OWNER}" ] && [ -t 0 ]; then\n'
            f'  exec {MANAGER} console\nfi\n'
            f'case "$SSH_ORIGINAL_COMMAND" in\n  {"|".join(PHONE)}) '
            f'exec /usr/bin/sudo -n {MANAGER} "$SSH_ORIGINAL_COMMAND" ;;\n  *) exit 1 ;;\nesac\n')
    sudo = OWNER + " ALL=(root) NOPASSWD: " + ", ".join(MANAGER + " " + op for op in PHONE) + "\n"
    return {
        GATE: gate, SUDO: sudo, KEYS: f'restrict,command="{GATE}" {key}\n',
        SSH: "PubkeyAuthentication yes\nPermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
        APT: 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n',
        STATE / "firewall.nft": rules(port),
        UNIT / (FILTER + ".service"): (
            "[Unit]\nAfter=local-fs.target nftables.service\nBefore=docker.service\n"
            "[Service]\nType=oneshot\nRemainAfterExit=yes\n"
            f"ExecStart=/usr/sbin/nft -f {STATE}/firewall.nft\n"
            "ExecStop=/usr/sbin/nft delete table inet myclaw_guided\n"
            "[Install]\nWantedBy=multi-user.target\n"
        ),
        **unit(PENDING, "rollback", "OnActiveSec=10min"),
        **unit(DAILY, "backup", "OnCalendar=*-*-* 03:15:00 UTC\nPersistent=true"),
    }


def system(*args, optional=False):
    return run("systemctl", *args, optional=optional)


def enable_timer(name):
    system("daemon-reload")
    system("enable", "--now", name + ".timer")
    require(system("is-active", "--quiet", name + ".timer", optional=True))


def remove_timer(name, expected):
    system("disable", "--now", name + ".timer", optional=True)
    for ext in (".timer", ".service"):
        file = UNIT / (name + ext)
        remove_owned(file, expected[file])


def remove_owned(file, content):
    if file.exists():
        require(file.is_file() and not file.is_symlink() and file.read_text() == content)
        file.unlink()


def verify_ssh(port, hardened):
    run("sshd", "-t")
    effective = dict(line.split(" ", 1) for line in run("sshd", "-T").splitlines() if " " in line)
    require(effective.get("port") == str(port) and effective.get("pubkeyauthentication") == "yes")
    if hardened:
        for option in ("permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication"):
            require(effective.get(option) == "no")


def rollback(info):
    if info["phase"] == "active":
        return
    files = plan(info["port"], info["key"])
    # Restore login first. A failed trial must never uninstall the assistant.
    if SSH.exists() or info.get("reload"):
        info["reload"] = True
        save(info)
    try:
        if info.get("reload"):
            remove_owned(SSH, files[SSH])
            run("sshd", "-t")
            system("reload", "ssh.service")
            info["reload"] = False
            save(info)
    finally:
        # A broken sshd configuration must not leave the trial firewall enabled.
        if (UNIT / (FILTER + ".service")).exists():
            system("disable", "--now", FILTER + ".service", optional=True)
            run("nft", "delete", "table", "inet", "myclaw_guided", optional=True)
            require(not run("nft", "list", "table", "inet", "myclaw_guided", optional=True))
    for path in (KEYS, SUDO, GATE, APT, UNIT / (FILTER + ".service"), STATE / "firewall.nft"):
        remove_owned(path, files[path])
    remove_timer(DAILY, files)
    if info.get("backups") and BACKUPS.is_dir() and not any(BACKUPS.iterdir()):
        BACKUPS.rmdir()
    if info.get("uid") and run("getent", "passwd", OWNER, optional=True):
        require(pwd.getpwnam(OWNER).pw_uid == info["uid"])
        run("usermod", "-L", "-s", "/usr/sbin/nologin", OWNER)
        # A session may still be closing. Never force-delete a user or recurse into its home.
        require(run("userdel", OWNER, optional=True))
    for directory in (HOME / ".ssh", HOME):
        if info.get("uid") and directory.exists() and not any(directory.iterdir()):
            directory.rmdir()
    remove_timer(PENDING, files)
    system("daemon-reload")
    (STATE / "state").unlink(missing_ok=True)
    if not any(STATE.iterdir()):
        STATE.rmdir()


def enroll(port, key):
    files = plan(port, key)
    require(not any(p.exists() or p.is_symlink() for p in (STATE, HOME, BACKUPS)))
    require(not run("getent", "passwd", OWNER, optional=True))
    require(not any(p.exists() or p.is_symlink() for p in files))
    for directory in (STATE.parent, HOME.parent, SSH.parent, UNIT, GATE.parent, APT.parent, BACKUPS.parent):
        private(directory)
    data = manifest()
    run("bash", TOOLS / "run.sh", "status", data["host"], timeout=180)
    check_key(key)
    verify_ssh(port, False)
    require(system("is-active", "--quiet", "ssh.service", optional=True))
    require(system("is-active", "--quiet", "systemd-logind.service", optional=True))
    for service in ("firewalld", "nftables"):
        require(not system("is-active", "--quiet", service, optional=True))
    if shutil.which("ufw"):
        require("Status: inactive" in run("ufw", "status"))
    run("apt-get", "-o", "DPkg::Lock::Timeout=90", "install", "--no-install-recommends",
        "--no-remove", "-y", "sudo", "nftables", "unattended-upgrades", "age", timeout=420)
    private(SUDO.parent)
    require(not run("nft", "list", "table", "inet", "myclaw_guided", optional=True))
    run("nft", "--check", "-f", "-", data=rules(port))
    material = run("age-keygen")
    secret = next(line for line in material.splitlines() if line.startswith("AGE-SECRET-KEY-"))
    public = run("age-keygen", "-y", data=secret + "\n")
    require(re.fullmatch("age1[a-z0-9]{58}", public))
    password = secrets.token_urlsafe(24)
    info = dict(key=key, port=port, phase="pending", owner=data["owner"], recipient=public,
                deadline=time.time() + 570)
    STATE.mkdir(mode=0o700)
    save(info)
    try:
        for name in (".service", ".timer"):
            path = UNIT / (PENDING + name)
            create(path, files[path], 0o644)
        enable_timer(PENDING)
        run("useradd", "-M", "-s", "/bin/bash", "-d", str(HOME), "-G", "sudo", OWNER)
        info["uid"] = pwd.getpwnam(OWNER).pw_uid
        save(info)
        HOME.mkdir(mode=0o755)
        HOME.chmod(0o755)
        KEYS.parent.mkdir(mode=0o755)
        KEYS.parent.chmod(0o755)
        create(KEYS, files[KEYS], 0o644)
        create(GATE, files[GATE], 0o755)
        run("visudo", "-cf", "-", data=files[SUDO])
        create(SUDO, files[SUDO], 0o440)
        run("chpasswd", data=f"{OWNER}:{password}\n")
        return f"KIT1 {password} {secret}"
    except BaseException:
        rollback(info)
        raise


def secure(info):
    require(info["phase"] == "recovered" and time.time() < info["deadline"] - 30)
    require(system("is-active", "--quiet", PENDING + ".timer", optional=True))
    files = plan(info["port"], info["key"])
    for path in (SSH, APT, STATE / "firewall.nft", UNIT / (FILTER + ".service")):
        create(path, files[path], 0o644)
    verify_ssh(info["port"], True)
    # Keep a way back if the phone disappears after sshd is reloaded.
    require(system("is-active", "--quiet", PENDING + ".timer", optional=True))
    system("daemon-reload")
    system("enable", "--now", FILTER + ".service")
    system("reload", "ssh.service")
    info["phase"] = "trial"
    save(info)
    return "TRIAL"


def archives(info):
    private(BACKUPS)
    for name in info.get("archives", []):
        require(re.fullmatch(r"profile-\d{8}T\d{6}Z\.tar\.age", name))
        path = BACKUPS / name
        if path.exists():
            require(path.is_file() and not path.is_symlink())
            yield path


def rotate(info):
    previous = list(archives(info))
    archive = BACKUPS / datetime.now(timezone.utc).strftime("profile-%Y%m%dT%H%M%SZ.tar.age")
    run("bash", TOOLS / "install.sh", "backup", "--archive", archive,
        "--recipient", info["recipient"], "--yes", timeout=2400)
    require(archive.is_file() and not archive.is_symlink() and archive.stat().st_size > 0)
    recent = [archive, *previous]
    info["archives"] = [f.name for f in recent[:7]]
    save(info)
    for old in recent[7:]:
        old.unlink()


def action(name, info):
    if name == "rollback":
        rollback(info)
        return "OK"
    data = manifest()
    require(info["owner"] == data["owner"])
    if name == "probe":
        require(info["phase"] in ("pending", "tested") and time.time() < info["deadline"])
        info["phase"] = "tested"
        save(info)
        return "KEY-OK"
    if name == "console":
        require(info["phase"] == "tested" and time.time() < info["deadline"])
        require(os.getenv("SUDO_USER") == OWNER and os.isatty(0))
        # A password SSH login can have a TTY too. Before changing sshd, prove
        # the recovery account has a local login independent of that service.
        session = run("loginctl", "show-session", "self", "-p", "Name", "-p", "Remote", "-p", "Service")
        fields = dict(line.split("=", 1) for line in session.splitlines() if "=" in line)
        require(fields.get("Name") == OWNER and fields.get("Remote") == "no" and
                fields.get("Service") == "login")
        info["phase"] = "recovered"
        save(info)
        return "Recovery verified. Return to the app."
    if name == "secure":
        return secure(info)
    if name == "confirm":
        require(info["phase"] == "trial" and time.time() < info["deadline"])
        files = plan(info["port"], info["key"])
        for ext in (".service", ".timer"):
            path = UNIT / (DAILY + ext)
            create(path, files[path], 0o644)
        BACKUPS.mkdir(mode=0o700)
        info["backups"] = True
        save(info)
        enable_timer(DAILY)
        system("enable", "--now", "apt-daily.timer", "apt-daily-upgrade.timer")
        info["phase"] = "active"
        save(info)
        remove_timer(PENDING, files)
        system("daemon-reload")
        return "PROTECTED"
    require(info["phase"] == "active" and name in PHONE)
    if name == "backup":
        rotate(info)
    elif name == "renew":
        run("bash", TOOLS / "https.sh", "renew", "--host", data["host"], "--yes", timeout=420)
    elif name == "restart":
        run("bash", TOOLS / "install.sh", "restart", "--yes", timeout=300)
    ok = run("bash", TOOLS / "run.sh", "status", data["host"], optional=True, timeout=180)
    disk = shutil.disk_usage(ROOT)
    last = max((f.stat().st_mtime for f in archives(info)), default=0)
    return "STATUS1 %d %d %d %d %s" % (ok, disk.free // 1048576, disk.total // 1048576, last, data["tag"])


@contextmanager
def locked():
    with open("/run/myclaw-guided.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def rollback_on_failure(name, phase):
    """A failed secure or confirm touches nothing before the trial. Tearing the enrollment
    down then would delete the recovery account the owner is still using; the pending timer
    cleans those refusals up at its deadline."""
    return name in ("secure", "confirm") and phase == "trial"


def main(args):
    os.umask(0o077)
    require(os.geteuid() == 0 and Path(__file__).resolve().parent == TOOLS.resolve(strict=True))
    require(TOOLS.resolve().parent == TOOLS.parent)
    private(TOOLS.parent)
    private(TOOLS.resolve())
    with locked():
        if len(args) == 2 and args[0] == "enroll":
            return enroll(int(args[1]), sys.stdin.read(1100).strip())
        require(len(args) == 1 and args[0] in (*PHONE, "secure", "rollback", "console"))
        private(STATE)
        info = json.loads((STATE / "state").read_text())
        try:
            return action(args[0], info)
        except BaseException:
            if rollback_on_failure(args[0], info["phase"]):
                rollback(info)
            raise


if __name__ == "__main__":
    try:
        print(main(sys.argv[1:]))
    except (Exception, KeyboardInterrupt):
        print("Host management unavailable. Check the provider console.", file=sys.stderr)
        sys.exit(1)
