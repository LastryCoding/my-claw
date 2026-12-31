"""Cold snapshots and isolated volume transfers. No plaintext temporary archive."""

import contextlib
import os
from pathlib import Path
import subprocess
import tempfile

from stack import require, volume_name


def tar_command(s, restore, source_tag):
    mount = "type=volume,source=" + volume_name(s, "home") + ",target=/home/claw"
    tar = ["docker", "run", "--rm", "--interactive", "--pull=never", "--network=none", "--read-only",
           "--cap-drop=ALL", "--security-opt=no-new-privileges:true", "--user=1000:1000",
           "--pids-limit=32", "--memory=256m", "--log-driver=none",
           "--mount", mount if restore else mount + ",readonly"]
    if restore:
        # Docker seeds a *new* volume from the image. Bun includes an empty root-owned
        # ~/app. GNU tar cannot restore metadata on it when a second backup contains it.
        # Only remove that empty image placeholder, as uid 1000, before reading any data.
        prepare = """cd /home/claw
if [ -d app ] && [ ! -L app ] && [ "$(stat -c %u app)" = 0 ]; then
  rmdir -- app
fi
exec /bin/tar "$@" """
        tar += ["--entrypoint", "/bin/sh", s["images"]["my-claw"], "-ec", prepare, "restore"]
    else:
        tar += ["--entrypoint", "/bin/tar", s["images"]["my-claw"]]
    tar += ["-C", "/home/claw", "--label=myclaw-easy-home-v" + source_tag]
    if restore:
        tar += ["--no-same-owner", "--no-overwrite-dir", "-xf", "-"]
    else:
        tar += ["-cf", "-", "."]
    return tar


def stream(source, sink, output, restore):
    with subprocess.Popen(source, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=None if restore else subprocess.DEVNULL) as reader:
        try:
            with subprocess.Popen(sink, stdin=reader.stdout, stdout=output,
                                  stderr=subprocess.DEVNULL if restore else None) as writer:
                reader.stdout.close()
                sink_rc = writer.wait()
        finally:
            reader.stdout.close()
        source_rc = reader.wait()
        require(source_rc == 0 and sink_rc == 0,
                "Archive transfer failed (reader %d, writer %d)." % (source_rc, sink_rc))


def clone_profile(previous, candidate):
    # There is no decryption key on a server configured for unattended age backups.
    # Clone the stopped source directly into a separate volume for the migration.
    stream(tar_command(previous, False, previous["tag"]),
           tar_command(candidate, True, previous["tag"]), subprocess.DEVNULL, False)


def transfer(args, s):
    # age gets a passphrase from the controlling terminal, never from this process.
    restore = args.action == "restore"
    age = ["age"]
    if restore:
        age += ["-d"]
        if args.identity:
            age += ["-i", str(args.identity)]
        age += [str(args.archive)]
    else:
        age += ["-r", args.recipient] if args.recipient else ["-p"]
    tar = tar_command(s, restore, s["tag"])
    with contextlib.ExitStack() as cleanup:
        source, sink = (age, tar) if restore else (tar, age)
        if restore:
            output = subprocess.DEVNULL
        else:
            fd, tmp = tempfile.mkstemp(dir=args.archive.parent, prefix=".easy-age-")
            cleanup.callback(Path(tmp).unlink, missing_ok=True)
            output = cleanup.enter_context(os.fdopen(fd, "wb"))
        stream(source, sink, output, restore)
        if not restore:
            os.fsync(output.fileno())
            output.close()
            # Atomic publication without overwriting an existing archive.
            if os.name == "nt":
                os.rename(tmp, args.archive)  # refuses replacement on Windows
            else:
                os.link(tmp, args.archive)
