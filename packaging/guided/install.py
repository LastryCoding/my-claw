"""Explicit, resumable operations on one MyClaw installation."""

import argparse
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys

# -I excludes both PYTHONPATH and the working directory. Load the reviewed
# helpers only from the same directory as this file.
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from stack import (NETWORK, PROJECT, SERVICES, VOLUMES, Refused, activate, allocate, atomic,
                   can_bind, check_daemon, compose, docker, healthy, images, inspect, inventory,
                   load, prepare_root, provision, require, secure, stack, valid_host)
from transfer import clone_profile, transfer


class AlreadyPaired(Refused):
    pass


def release():
    tag = (HERE / "version").read_text().strip()
    revision = (HERE / "revision").read_text().strip()
    require(re.fullmatch(r"\d+\.\d+\.\d+", tag) and re.fullmatch("[a-f0-9]{64}", revision),
            "Use the package created by scripts/pack-guided.mjs.")
    return tag, revision


def options():
    parser = argparse.ArgumentParser(prog="bash install.sh", allow_abbrev=False,
        description="Manage one personal MyClaw installation. Manage HTTPS with https.sh.")
    parser.add_argument("action", choices=["inspect", "plan", "apply", "status", "pair", "uninstall",
                                           "backup", "restore", "update", "restart"])
    parser.add_argument("--root", type=Path, default=Path("/opt/myclaw-easy"), help="absolute private state directory")
    parser.add_argument("--host", type=str.lower, help="DNS name or IPv4, no protocol, port or path")
    parser.add_argument("--port", type=int, help="local engine HTTP port, default 18080")
    parser.add_argument("--yes", action="store_true", help="confirm a change")
    parser.add_argument("--archive", type=Path, help="absolute .tar.age file for backup, restore or update")
    parser.add_argument("--recipient", help="age X25519 public key for backup or update, default interactive")
    parser.add_argument("--identity", type=Path, help="age private key file for restore, default interactive")
    args = parser.parse_args()
    require(args.host is None or valid_host(args.host), "Invalid HTTPS host.")
    require(args.port is None or 1024 <= args.port <= 65535, "Invalid local port.")
    require(args.yes or args.action in ("inspect", "plan", "status", "pair"), "Confirm with --yes.")
    if args.action in ("backup", "restore", "update"):
        require(args.archive and args.archive.is_absolute() and args.archive.name.endswith(".tar.age") and
                args.archive.parent.is_dir() and args.archive.resolve() == args.archive and
                args.root not in args.archive.parents, "Choose an absolute .tar.age path outside the installation.")
        if args.action == "restore":
            require(not args.recipient and args.archive.is_file(), "Restore archive not found.")
            if args.identity:
                require(args.identity.is_absolute() and args.identity.is_file(), "Identity file not found.")
                secure(args.identity)
        else:
            require(not args.identity and not args.archive.exists(), "Choose a new backup file.")
            require(args.recipient is None or re.fullmatch("age1[a-z0-9]{58}", args.recipient),
                    "Expected an age X25519 public key.")
    else:
        require(not (args.archive or args.recipient or args.identity), "Unexpected backup option.")
    return args


def switch(root, current, target):
    # The prior descriptor lets a retry tell an interrupted write from a local edit.
    next_state = dict(target, phase="removed", replacing=current)
    atomic(root / "manifest", next_state)
    atomic(root / "compose.yaml", stack(target))
    activate(root, next_state)


def save_or_update(args, s):
    root = args.root
    updating = args.action == "update"
    if updating:
        tag, revision = release()
        refs = images(tag, revision, False)
        if s["tag"] == tag and s["images"] == refs:
            print("Already installed. Nothing stopped or backed up.")
            return
        require(tuple(map(int, tag.split("."))) > tuple(map(int, s["tag"].split("."))),
                "Refusing a changed build at the same version or a downgrade.")
        for name in SERVICES:
            image = inspect("image", stack(s)["services"][name]["image"])
            require(image["Id"] == s["images"][name], "Missing rollback image.")
    require(shutil.which("age"), "Install age before taking an encrypted backup.")
    try:
        compose(root, "stop", "--timeout", "20")
        running, _, _ = inventory(s)
        require(running.keys() == SERVICES.keys() and not any(running.values()), "Incomplete shutdown.")
        transfer(args, s)
        print("Encrypted backup complete for MyClaw " + s["tag"] + ".")
        if updating:
            candidate = dict(s, tag=tag, images=refs, suffix="_" + secrets.token_hex(8))
            allocate(candidate, VOLUMES)
            clone_profile(s, candidate)
    except BaseException:
        compose(root, "start")
        raise
    if not updating:
        compose(root, "start")
        healthy(root, s, True)
        return
    try:
        compose(root, "down", "--timeout", "20")
    except BaseException as exc:
        # Compose may have removed just one service. Recheck ownership before
        # recreating missing containers from the still-current descriptor.
        inventory(s)
        activate(root, s)
        raise Refused("Update interrupted during shutdown. Previous version restarted.") from exc
    try:
        switch(root, s, candidate)
    except BaseException as exc:
        # Never roll an old binary forward onto data a new one may have migrated.
        running, _, _ = inventory(candidate)
        if running:
            compose(root, "down", "--timeout", "20")
        switch(root, candidate, s)
        raise Refused("Update failed. Previous version and profile restored.") from exc
    print("Previous volumes preserved. See the guided deployment guide for retention.")


def main():
    args = options()
    action, root = args.action, args.root
    check_daemon()
    prepare_root(root, False)
    existing = root.exists()
    s = load(root)
    running, volumes, gateway = inventory(s)
    host = args.host or (s and s["host"])
    port = args.port or (s["port"] if s else 18080)
    if s:
        require(host == s["host"] and port == s["port"], "Host or port differs from the manifest.")
    if action in ("inspect", "plan"):
        if not running.get("my-claw"):
            can_bind(port)
        refs = images(*release(), True)
        print("Docker ready. Verified images %d/2. Project %s. State %s." %
              (len(refs), PROJECT, s["phase"] if s else "absent"))
        print("Engine on 127.0.0.1:%d, private browser, two persistent volumes. HTTPS separate." % port)
        return
    if action == "uninstall":
        if s:
            if running:
                compose(root, "down", "--timeout", "20")
            if gateway:
                docker("network", "rm", NETWORK)
            if s["phase"] == "ready":
                s["phase"] = "removed"
                atomic(root / "manifest", s)
        print("Services removed. Volumes, images and manifest preserved.")
        return
    if action in ("apply", "restore"):
        if action == "restore":
            require(not s and not volumes and not running and not gateway,
                    "Restore requires a fresh installation.")
            require(shutil.which("age"), "Install age before restoring.")
        require(host, "Specify --host for the initial installation.")
        tag, revision = release()
        refs = images(tag, revision, False)
        if not running.get("my-claw"):
            can_bind(port)
        if not s:
            s = dict(schema=1, owner=secrets.token_hex(16), host=host, port=port, images=refs,
                     tag=tag, phase="new", gateway=None)
        require(s["phase"] != "restoring", "Incomplete restore. Refusing to start.")
        require(s["tag"] == tag and s["images"] == refs, "Different image. Use update with backup.")
        if running.keys() != SERVICES.keys() or not all(running.values()) or s["phase"] != "ready":
            if not existing:
                prepare_root(root, True)
            provision(root, s, volumes, gateway)
            if action == "restore":
                s["phase"] = "restoring"
                atomic(root / "manifest", s)
                transfer(args, s)
                s["phase"] = "removed"
                atomic(root / "manifest", s)
            activate(root, s)
        else:
            healthy(root, s, False)
            print("Already running. No change.")
        return
    if action == "restart":
        require(s and s["phase"] == "ready", "MyClaw is not installed.")
        if running.keys() == SERVICES.keys() and all(running.values()):
            compose(root, "restart", "--timeout", "20")
            healthy(root, s, True)
        else:
            # An interrupted cold backup leaves the services stopped on purpose (compose stop);
            # the phone's restart is the way back, so a partial shutdown must not refuse it.
            activate(root, s)
        return
    require(s and s["phase"] == "ready" and running.keys() == SERVICES.keys() and all(running.values()),
            "MyClaw is not running.")
    healthy(root, s, False)
    if action in ("backup", "update"):
        save_or_update(args, s)
    elif action == "status":
        print("MyClaw %s running on 127.0.0.1:%d. Browser ready." % (s["tag"], port))
    elif action == "pair":
        base = "https://" + host
        result = compose(root, "exec", "-T", "my-claw", "myclaw", "setup", "--url", base)
        if "Already paired" in result:
            raise AlreadyPaired("Already paired. Use an existing device to invite another phone.")
        links = re.findall(r"^Web[ \t]+(" + re.escape(base) + r"/pair#[0-9A-HJKMNP-TV-Z]{8})\r?$", result, re.M)
        require(len(links) == 1, "No verified pairing link.")
        print(links[0])


if __name__ == "__main__":
    try:
        main()
    except AlreadyPaired as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(37)
    except Refused as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, IndexError, KeyError, TypeError, subprocess.SubprocessError):
        print("Check failed. Verify local package files, permissions and Docker.", file=sys.stderr)
        sys.exit(1)
