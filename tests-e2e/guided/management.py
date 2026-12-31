"""Test the host state machine without modifying a host, user account, or service."""
from pathlib import Path
import re
import shutil
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

if sys.platform == "win32":
    for name in ("fcntl", "pwd"):
        sys.modules[name] = Mock()
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packaging/guided"))
import manage as m


@unittest.skipUnless(sys.platform == "linux" and all(shutil.which(x) for x in
                     ("age-keygen", "ssh-keygen", "visudo")), "Linux host tools required")
class HostFormats(unittest.TestCase):
    def test_native_key_and_sudo_formats(self):
        # Use real parsers, but never write to the system or install our generated key.
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "key"
            m.run("ssh-keygen", "-q", "-t", "rsa", "-b", "3072", "-f", path, "-N", "")
            key = " ".join(path.with_suffix(".pub").read_text().split()[:2])
            m.check_key(key)
            files = m.plan(22, key)
            m.run("visudo", "-cf", "-", data=files[m.SUDO])
            m.run("sh", "-n", data=files[m.GATE])
        secret = next(line for line in m.run("age-keygen").splitlines() if line.startswith("AGE-"))
        m.require(bool(re.fullmatch(r"AGE-SECRET-KEY-1[A-Z0-9]{58}", secret)))
        self.assertRegex(m.run("age-keygen", "-y", data=secret + "\n"), "^age1[a-z0-9]{58}$")


class Management(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name in ("UNIT", "HOME", "KEYS", "STATE", "BACKUPS", "SSH", "SUDO", "GATE", "APT", "ROOT"):
            self.replace(name, self.root / name)
        for path in (m.UNIT, m.STATE, m.ROOT):
            path.mkdir()
        self.info = dict(owner="a" * 32, port=2222, key="ssh-rsa " + "A" * 512,
                         phase="pending", deadline=m.time.time() + 300, recipient="age1" + "a" * 58)
        self.replace("manifest", Mock(return_value=dict(owner=self.info["owner"], host="vps.example", tag="1.0.0")))
        self.replace("system", Mock(return_value=True))
        self.replace("run", Mock(side_effect=lambda *a, **kw: a[:2] != ("nft", "list")))
        self.replace("private", Mock())
        self.replace("verify_ssh", Mock())
        if not hasattr(m.os, "fchmod"):
            stub = patch.object(m.os, "fchmod", create=True)
            stub.start()
            self.addCleanup(stub.stop)
        files = m.plan(2222, self.info["key"])
        for ext in (".service", ".timer"):
            file = m.UNIT / (m.PENDING + ext)
            m.create(file, files[file])
        m.save(self.info)

    def replace(self, name, value):
        stub = patch.object(m, name, value)
        stub.start()
        self.addCleanup(stub.stop)

    def act(self, name):
        return m.action(name, self.info)

    def test_forced_key_and_privileges(self):
        files = m.plan(2222, self.info["key"])
        self.assertTrue(files[m.KEYS].startswith('restrict,command="'))
        self.assertNotIn("eval", files[m.GATE])
        self.assertNotIn("*", files[m.SUDO])
        for command in ("secure", "enroll", "rollback", "restore", "update", "shell", "console"):
            self.assertNotIn(command, files[m.SUDO])
        for suffix in ("\nssh-rsa BBBB", ' command="id"', " ", ";", "\n"):
            with self.assertRaises(m.Refused):
                m.check_key(self.info["key"] + suffix)
        m.run.side_effect = None
        m.run.return_value = "2048 SHA256:abc (RSA)"
        with self.assertRaises(m.Refused):
            m.check_key(self.info["key"])

    def test_input_filter_is_scoped(self):
        for port in (0, -1, 80, 443, 18080, 65536, True, "22;flush ruleset"):
            with self.assertRaises(m.Refused):
                m.rules(port)
        rules = m.rules(2222)
        self.assertIn("2222, 80, 443", rules)
        for forbidden in ("flush", "forward", "18080"):
            self.assertNotIn(forbidden, rules)

    def test_requires_probe_timer_and_deadline(self):
        for action in ("secure", "confirm", "status", "restart"):
            with self.assertRaises(m.Refused):
                self.act(action)
        self.assertEqual(self.act("probe"), "KEY-OK")
        with self.assertRaises(m.Refused):
            self.act("secure")
        with patch.object(m.os, "isatty", return_value=False), self.assertRaises(m.Refused):
            self.act("console")
        self.console()
        m.system.return_value = False
        with self.assertRaises(m.Refused):
            self.act("secure")
        m.system.return_value = True
        self.info["deadline"] = 0
        with self.assertRaises(m.Refused):
            self.act("secure")
        self.assertFalse(m.SSH.exists())

    def console(self):
        session = f"Name={m.OWNER}\nRemote=no\nService=login"
        with patch.dict(m.os.environ, SUDO_USER=m.OWNER), patch.object(m.os, "isatty", return_value=True), \
                patch.object(m, "run", return_value=session):
            self.assertIn("verified", self.act("console"))

    def test_remote_or_unverified_terminal_cannot_approve_ssh_lockdown(self):
        self.act("probe")
        for session in ("", "Name=other\nRemote=no\nService=login",
                        f"Name={m.OWNER}\nRemote=yes\nService=sshd",
                        f"Name={m.OWNER}\nRemote=no\nService=sshd"):
            with self.subTest(session=session), patch.dict(m.os.environ, SUDO_USER=m.OWNER), \
                    patch.object(m.os, "isatty", return_value=True), patch.object(m, "run", return_value=session):
                with self.assertRaises(m.Refused):
                    self.act("console")
                with self.assertRaises(m.Refused):
                    self.act("secure")
                self.assertEqual(self.info["phase"], "tested")

    def test_refusal_before_trial_keeps_the_enrollment(self):
        self.assertTrue(m.rollback_on_failure("secure", "trial"))
        self.assertTrue(m.rollback_on_failure("confirm", "trial"))
        cases = (("secure", "pending"), ("secure", "tested"), ("secure", "recovered"),
                 ("confirm", "recovered"), ("confirm", "active"), ("status", "trial"))
        for name, phase in cases:
            self.assertFalse(m.rollback_on_failure(name, phase), (name, phase))

    def trial(self):
        self.act("probe")
        self.console()
        self.assertEqual(self.act("secure"), "TRIAL")
        self.assertIn("PermitRootLogin no", m.SSH.read_text())
        m.verify_ssh.assert_called_once_with(2222, True)

    def test_disconnected_phone_reverts_trial(self):
        self.trial()
        self.act("rollback")
        self.assertFalse(m.SSH.exists())
        self.assertFalse(m.STATE.exists())
        self.assertTrue(m.ROOT.exists())
        m.system.assert_any_call("reload", "ssh.service")

    def test_preserves_unrelated_changes(self):
        self.trial()
        m.SSH.write_text("changed by operator")
        with self.assertRaises(m.Refused):
            self.act("rollback")
        self.assertEqual(m.SSH.read_text(), "changed by operator")
        m.run.assert_any_call("nft", "delete", "table", "inet", "myclaw_guided", optional=True)

    def test_retries_failed_reload_and_busy_console_sessions(self):
        self.trial()
        def reload(*args, **kwargs):
            if args[0] == "reload":
                raise m.Refused()
            return True
        m.system.side_effect = reload
        with self.assertRaises(m.Refused):
            self.act("rollback")
        self.assertTrue(self.info["reload"])
        m.system.side_effect = None
        self.info["uid"] = 1001
        m.run.side_effect = lambda *a, **kw: a[0] != "userdel" and a[:2] != ("nft", "list")
        with patch.object(m.pwd, "getpwnam", return_value=Mock(pw_uid=1001)), self.assertRaises(m.Refused):
            self.act("rollback")
        self.assertFalse(self.info["reload"])
        self.assertTrue((m.UNIT / (m.PENDING + ".timer")).exists())
        self.assertTrue((m.STATE / "state").exists())

    def test_success_and_owner_binding(self):
        self.trial()
        self.assertEqual(self.act("confirm"), "PROTECTED")
        self.act("rollback")
        self.assertTrue(m.SSH.exists())
        self.assertFalse((m.UNIT / (m.PENDING + ".timer")).exists())
        self.assertTrue((m.UNIT / (m.DAILY + ".timer")).exists())
        self.assertTrue(self.act("status").startswith("STATUS1 1 "))
        self.assertTrue(self.act("restart").startswith("STATUS1 1 "))
        m.run.assert_any_call("bash", m.TOOLS / "install.sh", "restart", "--yes", timeout=300)
        self.info["owner"] = "b" * 32
        with self.assertRaises(m.Refused):
            self.act("backup")

    def test_only_rotates_recorded_archives_after_success(self):
        self.trial()
        self.act("confirm")
        names = [f"profile-2025010{day}T000000Z.tar.age" for day in range(1, 9)]
        for name in names:
            (m.BACKUPS / name).write_bytes(b"old")
        self.info["archives"] = names[1:][::-1]
        with self.assertRaises(m.Refused):
            m.rotate(self.info)
        self.assertEqual(len(list(m.BACKUPS.iterdir())), 8)

        def fake_backup(*args, **kwargs):
            args[args.index("--archive") + 1].write_bytes(b"new")
        m.run.side_effect = fake_backup
        m.rotate(self.info)
        self.assertEqual(len(self.info["archives"]), 7)
        self.assertTrue((m.BACKUPS / names[0]).exists())
        self.assertFalse((m.BACKUPS / names[1]).exists())


if __name__ == "__main__":
    unittest.main()
