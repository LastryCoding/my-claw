"""Real manifest/Compose logic against an isolated, in-memory Docker daemon."""

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packaging" / "guided"))
import install
import stack
from stack import CP, NETWORK, OWNER, PROJECT, VOLUMES, Refused, load

HOST = "assistant.example.org"
INIT = ("--host", HOST, "--yes")
REVISION = "a" * 64
VERSION = "1.0.0"


class Engine(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve() / "state"
        self.archive = self.root.parent / "backup.tar.age"
        self.ids = {"my-claw": "a" * 64, "browser": "b" * 64}
        self.network = None
        self.volumes = {}
        self.containers = {}
        self.calls = []
        self.version = VERSION
        self.digests = {VERSION: "sha256:" + "d" * 64, "2.0.0": "sha256:" + "e" * 64}
        self.revision = REVISION
        self.setup_output = "Code    ABCD-1234\nWeb     https://" + HOST + "/pair#ABCD1234\nApp     secret\n"
        self.fail_version = None
        self.replace(subprocess, "run", self.fail)
        self.replace(subprocess, "Popen", self.fail)
        self.replace(stack.socket, "socket", self.fail)
        self.replace(install.shutil, "which", lambda binary: binary)
        self.replace(install, "release", lambda: (self.version, REVISION))
        self.replace(install, "check_daemon", lambda: None)
        self.replace(install, "can_bind", lambda _: None)
        for module in (stack, install):
            self.replace(module, "docker", self.docker)
            self.replace(module, "healthy", self.healthy)
        if os.name == "posix":
            import fcntl
            # This suite simulates multiple CLI invocations in one interpreter.
            self.replace(fcntl, "flock", lambda *_: None)

    def replace(self, module, name, value):
        mocked = patch.object(module, name, value)
        mocked.start()
        self.addCleanup(mocked.stop)

    def healthy(self, root, state, wait):
        if state["tag"] == self.fail_version:
            raise Refused("failed health check")

    def docker(self, *argv, **kwargs):
        self.calls.append(argv)
        kind, sub, *args = argv
        if kind == "image":
            digest = self.digests.get(args[-1].split(":")[-1])
            if sub == "ls":
                return digest or ""
            if not digest:
                raise Refused("missing image")
            labels = {"org.opencontainers.image.revision": self.revision}
            return json.dumps([dict(Os="linux", Architecture="amd64", Id=digest,
                                    Config=dict(User="claw", Labels=labels))])
        if kind == "network":
            if sub == "ls":
                return self.network["Id"] if self.network else ""
            if sub == "create":
                self.network = dict(Id="e" * 64, Name=NETWORK, Driver="bridge",
                    Labels={OWNER: args[-2].split("=")[1]}, IPAM={"Config": [{"Gateway": "172.29.0.1"}]})
                return self.network["Id"]
            if sub == "rm":
                self.network = None
                return ""
            if sub == "inspect":
                return json.dumps([self.network])
        if kind == "volume":
            if sub == "ls":
                name = args[-1].removeprefix("name=^").removesuffix("$")
                return name if name in self.volumes else ""
            if sub == "create":
                self.assertNotIn(args[-1], self.volumes)
                self.volumes[args[-1]] = dict(Driver="local", Labels={OWNER: args[-2].split("=")[1]})
                return args[-1]
            if sub == "inspect":
                return json.dumps([self.volumes[args[-1]]])
        if kind == "container":
            if sub == "ls":
                return " ".join(self.containers)
            if sub == "inspect":
                return json.dumps([self.containers[args[-1]]])
        if kind == "compose":
            self.assertEqual([sub, *args[:2]], ["-p", PROJECT, "-f"])
            spec = json.loads(Path(args[2]).read_text())
            command = args[3]
            if command == "up":
                self.assertLessEqual({"--no-build", "--pull", "never"}, set(args))
                for name, cfg in spec["services"].items():
                    ports = {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18080"}]} if "ports" in cfg else {}
                    labels = {**cfg["labels"], CP+"project": PROJECT, CP+"service": name}
                    mounts = [dict(Name=spec["volumes"][k]["name"], Destination=v, RW=True, Type="volume")
                              for k, v in VOLUMES.items()]
                    network = self.network["Id"]
                    self.containers[self.ids[name]] = dict(
                        Id=self.ids[name], Name="/"+cfg["container_name"], Mounts=mounts,
                        Image=self.digests[cfg["image"].split(":")[-1]], Config=dict(Labels=labels, User=cfg["user"]),
                        HostConfig=dict(NetworkMode=NETWORK if name == "browser" else network, Privileged=False,
                            ReadonlyRootfs=cfg["read_only"], CapDrop=cfg["cap_drop"], SecurityOpt=cfg["security_opt"],
                            PortBindings=ports, Memory=1000, NanoCpus=1000, PidsLimit=192),
                        NetworkSettings=dict(Networks={NETWORK: {"NetworkID": network}}), State=dict(Running=True))
                return ""
            if command == "exec":
                return self.setup_output if "setup" in args else ""
            if command in ("stop", "start"):
                for container in self.containers.values():
                    container["State"]["Running"] = command == "start"
                return ""
            if command == "restart":
                for container in self.containers.values():
                    container["State"]["Running"] = True
                return ""
            if command == "down":
                self.assertFalse({"--volumes", "-v", "--remove-orphans"}.intersection(args))
                self.containers.clear()
                return ""
        self.fail(argv)

    def command(self, action, *extra, error=None):
        self.calls.clear()
        out = io.StringIO()
        argv = ["install.sh", action, "--root", str(self.root), *map(str, extra)]
        with patch.object(sys, "argv", argv), contextlib.redirect_stdout(out):
            if error:
                with self.assertRaisesRegex(Refused, error) as caught:
                    install.main()
                self.assertNotRegex(str(caught.exception), "secret|ABCD1234")
            else:
                install.main()
        self.assertNotRegex(out.getvalue(), "secret|ABCD-1234")
        if action != "pair" or error:
            self.assertNotIn("ABCD1234", out.getvalue())
        return out.getvalue()

    def test_preview_and_input_validation(self):
        self.digests.clear()
        for action in ("inspect", "plan"):
            self.assertIn("0/2", self.command(action))
            self.assertFalse(self.root.exists())
        for address in ("a:443", "https://a", "1.2.3.999", "0.0.01.4", "-abc", "a/b", "a_b", "a..b", "user@host"):
            self.command("plan", "--host=" + address, error="Invalid")
        self.command("plan", "--port", "443", error="Invalid")
        self.command("apply", error="--yes")
        self.command("uninstall", error="--yes")
        self.command("apply", *INIT, error="missing")
        self.assertFalse(self.root.exists())

    def test_local_daemon_and_dedicated_folder_required(self):
        with patch.object(install, "check_daemon", stack.check_daemon):
            with patch.dict(os.environ, {"DOCKER_HOST": "tcp://remote.example.org:2376"}):
                self.command("plan", error="without DOCKER_HOST")
                self.assertFalse(self.calls)
            context = [{"Endpoints": {"docker": {"Host": "ssh://remote.example.org"}}}]
            with patch.dict(os.environ, {"DOCKER_HOST": ""}), patch.object(stack, "docker", return_value=json.dumps(context)):
                self.command("apply", *INIT, error="local Docker")
        self.assertFalse(self.root.exists())
        self.root.mkdir(mode=0o700)
        foreign = self.root / "other-project"
        foreign.write_text("unchanged")
        self.command("apply", *INIT, error="not dedicated")
        self.assertFalse(self.calls)
        self.assertEqual(foreign.read_text(), "unchanged")

    def test_install_pair_remove_and_resume(self):
        self.command("apply", *INIT)
        spec = json.loads((self.root / "compose.yaml").read_text())
        engine = spec["services"]["my-claw"]
        self.assertEqual(engine["ports"], ["127.0.0.1:18080:8080"])
        self.assertEqual(engine["environment"]["MYCLAW_PUBLIC_URL"], "https://" + HOST)
        self.assertEqual(engine["environment"]["EASY_GATEWAY"], "172.29.0.1")
        self.assertNotIn("ports", spec["services"]["browser"])
        self.assertIn("SingletonLock", spec["services"]["browser"]["entrypoint"][-1])
        for service in spec["services"].values():
            self.assertEqual(service["volumes"], ["home:/home/claw", "tmp:/tmp"])
            self.assertEqual(service["pull_policy"], "never")
            self.assertTrue(service["read_only"] and service["mem_limit"] and service["pids_limit"] and service["cpus"])
        self.assertNotIn("docker.sock", str(spec))
        owner = load(self.root)["owner"]
        self.assertIn("Already running", self.command("apply", "--yes"))
        self.assertFalse(any("up" in c or "create" in c for c in self.calls))
        self.command("status")
        self.assertEqual(self.command("pair"), "https://" + HOST + "/pair#ABCD1234\n")
        self.setup_output = "Web    https://other.example.org/pair#ABCD1234"
        self.command("pair", error="No verified")
        self.setup_output = "Already paired (1 device connected)."
        with self.assertRaises(install.AlreadyPaired):
            self.command("pair")
        self.command("uninstall", "--yes")
        self.command("uninstall", "--yes")
        self.assertEqual(len(self.volumes), 2)
        self.assertFalse(self.containers or self.network)
        self.command("apply", "--yes")
        self.assertEqual(load(self.root)["owner"], owner)
        self.assertFalse(any("create" in c and "volume" in c for c in self.calls))

    def test_foreign_resources_and_missing_profile(self):
        home = PROJECT + "_home"
        self.volumes[home] = dict(Driver="local", Labels={OWNER: "other"})
        self.command("apply", *INIT, error="conflict")
        self.volumes.clear()
        self.revision = "bad"
        self.command("apply", *INIT, error="Unexpected image")
        self.revision = REVISION
        self.command("apply", *INIT)
        engine = self.containers[self.ids["my-claw"]]
        engine["NetworkSettings"]["Networks"]["external"] = {}
        self.command("uninstall", "--yes", error="conflict")
        del engine["NetworkSettings"]["Networks"]["external"]
        engine["HostConfig"]["PortBindings"]["8080/tcp"][0]["HostIp"] = "0.0.0.0"
        self.command("pair", error="conflict")
        engine["HostConfig"]["PortBindings"]["8080/tcp"][0]["HostIp"] = "127.0.0.1"
        self.volumes[home]["Labels"][OWNER] = "unknown"
        self.command("uninstall", "--yes", error="conflict")
        self.assertFalse(any("down" in c for c in self.calls))
        self.containers.clear()
        self.volumes.clear()
        self.command("apply", "--yes", error="Missing persistent")
        self.assertFalse(any("create" in c for c in self.calls))

    def test_configuration_and_image_tampering(self):
        self.command("apply", *INIT)
        self.command("apply", "--yes", "--host", "other.example.org", error="differs")
        self.digests[VERSION] = "sha256:" + "f" * 64
        self.command("apply", "--yes", error="Different image")
        self.command("update", "--yes", "--archive", self.archive, error="same version")
        (self.root / "compose.yaml").write_text("{}")
        self.command("uninstall", "--yes", error="Modified")
        self.assertEqual(len(self.containers), 2)

    def test_cold_backup_and_upgrade(self):
        self.command("apply", *INIT)
        saved = []

        def snapshot(args, state):
            self.assertFalse(any(c["State"]["Running"] for c in self.containers.values()))
            saved.append(state["tag"])
            if len(saved) == 1:
                raise Refused("interrupted")

        self.replace(install, "transfer", snapshot)
        self.command("backup", "--yes", "--archive", self.archive, error="interrupted")
        self.command("status")
        self.command("backup", "--yes", "--archive", self.archive)
        self.command("status")
        self.version = "2.0.0"
        with patch.object(install, "clone_profile") as clone:
            self.command("update", "--yes", "--archive", self.archive)
        clone.assert_called_once()
        old, new = clone.call_args.args
        self.assertNotEqual(stack.volume_name(old, "home"), stack.volume_name(new, "home"))
        self.assertEqual(saved, [VERSION] * 3)
        self.assertEqual(load(self.root)["tag"], self.version)
        self.command("status")
        self.archive.write_bytes(b"ciphertext")
        self.command("backup", "--yes", "--archive", self.archive, error="new backup")
        self.command("restore", "--yes", "--archive", self.archive, error="fresh")

    def test_restart_starts_services_left_stopped_by_an_interrupted_backup(self):
        self.command("apply", *INIT)
        # Killed mid-backup (timeout, SIGKILL, power cut): save_or_update never reached its
        # restart and compose stop left both services stopped on purpose.
        for container in self.containers.values():
            container["State"]["Running"] = False
        self.command("status", error="not running")
        self.command("restart", "--yes")
        self.assertTrue(all(c["State"]["Running"] for c in self.containers.values()))
        self.command("restart", "--yes")
        self.assertTrue(all(c["State"]["Running"] for c in self.containers.values()))

    def test_interrupted_removal_restarts_previous_version(self):
        self.command("apply", *INIT)
        original = load(self.root)
        self.version = "2.0.0"

        def partial_down(root, *args):
            if args[0] == "down":
                del self.containers[self.ids["browser"]]
                raise Refused("interrupted")
            return stack.compose(root, *args)

        with patch.object(install, "transfer"), patch.object(install, "clone_profile"), \
                patch.object(install, "compose", partial_down):
            self.command("update", "--yes", "--archive", self.archive, error="Previous version restarted")
        self.assertEqual(load(self.root), original)
        self.command("status")

    def test_failed_upgrade_restores_untouched_profile(self):
        self.command("apply", *INIT)
        original = load(self.root)
        self.version = self.fail_version = "2.0.0"
        with patch.object(install, "transfer"), patch.object(install, "clone_profile"):
            self.command("update", "--yes", "--archive", self.archive, error="Previous version")
        self.assertEqual(load(self.root), original)
        self.assertEqual(len(self.volumes), 4)
        self.command("status")

    def test_failed_restore_never_launches(self):
        self.archive.write_bytes(b"broken")

        def corrupt(args, state):
            self.assertEqual(load(self.root)["phase"], "restoring")
            raise Refused("corruption")

        self.replace(install, "transfer", corrupt)
        self.command("restore", *INIT, "--archive", self.archive, error="corruption")
        self.assertFalse(self.containers)
        self.command("apply", *INIT, error="Incomplete restore")
        self.assertFalse(self.containers)

    def test_archive_pipeline_and_failure(self):
        commands = []
        broken = True

        class Pipe:
            def __init__(self, argv, stdin, stdout, stderr):
                commands.append(argv)
                self.argv = argv
                if stdout == subprocess.PIPE:
                    self.stdout = io.BytesIO(b"tar")
                elif stdout != subprocess.DEVNULL:
                    if argv[0] != "age" or stdin.read() != b"tar":
                        raise AssertionError("Unexpected pipeline")
                    stdout.write(b"ciphertext")
                    stdout.flush()

            def wait(self):
                return int(broken and self.argv[0] == "docker")

            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

        self.replace(subprocess, "Popen", Pipe)
        self.command("apply", *INIT)
        public = "age1" + "x" * 58
        args = ("--yes", "--archive", self.archive, "--recipient", public)
        self.command("backup", *args, error="transfer failed")
        self.assertFalse(self.archive.exists())
        broken = False
        self.command("backup", *args)
        tar, age = commands[-2:]
        self.assertLessEqual({"--network=none", "--read-only", "--cap-drop=ALL"}, set(tar))
        self.assertIn("type=volume,source=myclaw-easy_home,target=/home/claw,readonly", tar)
        self.assertEqual(age, ["age", "-r", public])
        self.assertEqual(self.archive.read_bytes(), b"ciphertext")
        self.assertIn("--label=myclaw-easy-home-v" + VERSION, tar)
        self.network = None
        self.containers.clear()
        self.volumes.clear()
        self.root = self.root.parent / "target"
        identity = self.archive.parent / "test-identity"
        identity.write_text("fixture")
        identity.chmod(0o600)
        self.command("restore", *INIT, "--archive", self.archive, "--identity", identity)
        age, tar = commands[-2:]
        self.assertEqual(age, ["age", "-d", "-i", str(identity), str(self.archive)])
        self.assertLessEqual({"--interactive", "--no-same-owner", "-xf", "--user=1000:1000", "--cap-drop=ALL"}, set(tar))
        setup = tar[tar.index("-ec") + 1]
        self.assertIn("rmdir -- app", setup)
        self.assertIn("[ ! -L app ]", setup)
        self.assertNotIn("rm -", setup)
        self.assertIn("type=volume,source=myclaw-easy_home,target=/home/claw", tar)
        self.assertEqual(load(self.root)["phase"], "ready")


if __name__ == "__main__" and os.environ.get("GUIDED_E2E") == "1":
    unittest.main()
