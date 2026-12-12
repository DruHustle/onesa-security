import unittest
from pathlib import Path
from unittest.mock import patch
import tempfile
import collector


class CollectorTests(unittest.TestCase):
    @patch("collector.sys.platform", "linux")
    def test_reads_actual_host_with_hashed_identifier(self):
        with tempfile.NamedTemporaryFile(mode="w") as f:
            f.write("secret-machine-identifier")
            f.flush()
            with patch("collector.Path", return_value=Path(f.name)):
                result = collector.snapshot()
            self.assertNotIn("secret-machine-identifier", str(result))
            self.assertEqual(result["category"], "endpoint")
            self.assertTrue(result["external_ref"].startswith("linux-"))


    @unittest.skipUnless(__import__("sys").platform.startswith("linux"), "Linux collector CLI")
    def test_read_only_posture_cli_invokes_registered_helper(self):
        # Exercise the actual CLI entrypoint with an isolated response, not a
        # production collector or an external API. A helper defined after the
        # __main__ invocation would raise NameError at this point.
        import runpy
        import sys
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as directory:
            credential = Path(directory) / "synthetic-collector-token"
            credential.write_text("test-only-token", encoding="utf-8")
            credential.chmod(0o600)
            argv = [
                "collector.py", "--api", "https://security.example.invalid",
                "--credential-file", str(credential), "--read-only-ssh-posture",
            ]
            with patch.object(sys, "argv", argv), patch("urllib.request.urlopen") as request:
                request.return_value.__enter__.return_value.status = 200
                request.return_value.__enter__.return_value.read.return_value = b"{}"
                runpy.run_path(str(Path(collector.__file__)), run_name="__main__")
                self.assertGreaterEqual(request.call_count, 1)



    def test_refuses_unsafe_collector_origins_before_loading_credentials(self):
        untrusted = [
            "http://security.example.invalid",
            "https://user@security.example.invalid",
            "https://user:pass@security.example.invalid",  # pragma: allowlist secret
            "https://security.example.invalid/?debug=1",
            "https://security.example.invalid/#fragment",
            "https://security.example.invalid/other",
        ]
        for origin in untrusted:
            with self.subTest(origin=origin), patch("collector.urlopen") as network:
                with self.assertRaises(ValueError):
                    collector.send(origin, "no-such-credential-file", None)
                network.assert_not_called()


class SshFailureTests(unittest.TestCase):
    NOW = __import__("datetime").datetime(2026, 12, 12, 15, 30, tzinfo=__import__("datetime").timezone.utc)

    def read(self, lines, **kwargs):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".log") as log:
            log.write("\n".join(lines) + "\n")
            log.flush()
            return collector.ssh_failures(log.name, "linux-abc", now=self.NOW, **kwargs)

    def test_reports_only_failed_ssh_sign_ins_in_window(self):
        events, skipped = self.read([
            "2026-12-12T15:28:01.123456+00:00 host sshd[41]: Failed password for invalid user admin from 192.0.2.7 port 50122 ssh2",
            "2026-12-12T15:28:02.000001+00:00 host sshd-session[42]: Failed password for root from 192.0.2.7 port 50123 ssh2",
            "2026-12-12T16:28:03+01:00 host sshd[43]: Failed publickey for deploy from 192.0.2.8 port 50124 ssh2",
            "2026-12-12T15:28:04+00:00 host sshd[44]: Accepted publickey for deploy from 192.0.2.8 port 50125 ssh2",
            "2026-12-12T15:28:05+00:00 host sudo: pam_unix(sudo:auth): authentication failure; user=deploy",
            "2026-12-12T14:00:00+00:00 host sshd[45]: Failed password for root from 192.0.2.7 port 50126 ssh2",
            "Dec 12 15:29:00 host sshd[46]: Failed password for root from 192.0.2.7 port 50127 ssh2",
        ])
        self.assertEqual([e["subject_ref"] for e in events], ["ssh-user:admin", "ssh-user:root", "ssh-user:deploy"])
        self.assertEqual(skipped, 1, "the traditional-format line is counted as skipped")
        self.assertTrue(all(e["event_type"] == "auth.failure" and e["asset_ref"] == "linux-abc" for e in events))
        self.assertEqual(events[2]["occurred_at"], "2026-12-12T16:28:03+01:00")
        blob = str(events)
        self.assertNotIn("192.0.2", blob)
        self.assertNotIn("port", blob)

    def test_hashes_implausible_user_names_and_ids_are_stable(self):
        line = "2026-12-12T15:29:00+00:00 host sshd[7]: Failed password for invalid user $(reboot) from 192.0.2.1 port 1 ssh2"
        first, _ = self.read([line])
        again, _ = self.read([line])
        self.assertTrue(first[0]["subject_ref"].startswith("ssh-user-hash:"))
        self.assertNotIn("reboot", first[0]["subject_ref"])
        self.assertEqual(first[0]["external_id"], again[0]["external_id"])
        import re
        for event in first:
            self.assertRegex(event["external_id"], r"^[A-Za-z0-9_.:-]{8,120}$")
            self.assertRegex(event["subject_ref"], r"^[A-Za-z0-9_.:-]{3,120}$")
            self.assertIsNotNone(re.match(r"^\d{4}-", event["occurred_at"]))

    def test_client_key_must_be_private_and_paired(self):
        with tempfile.TemporaryDirectory() as directory:
            credential = Path(directory) / "token"
            credential.write_text("t", encoding="utf-8")
            credential.chmod(0o600)
            key = Path(directory) / "client.key"
            key.write_text("k", encoding="utf-8")
            key.chmod(0o644)
            with patch("collector.urlopen") as network:
                with self.assertRaises(ValueError):
                    collector.send("https://security.example.invalid", str(credential), None,
                                   client_cert=str(key), client_key=str(key))
                with self.assertRaises(ValueError):
                    collector.send("https://security.example.invalid", str(credential), None, client_cert=str(key))
                network.assert_not_called()


class RequestTests(unittest.TestCase):
    def test_every_request_names_the_agent(self):
        with tempfile.TemporaryDirectory() as directory:
            credential = Path(directory) / "token"
            credential.write_text("test-only-token", encoding="utf-8")
            credential.chmod(0o600)
            with patch("collector.urlopen") as network, patch("collector.snapshot",
                    return_value={"external_ref": "linux-abc", "category": "endpoint", "label": "h", "os_family": "linux"}):
                network.return_value.__enter__.return_value.status = 200
                network.return_value.__enter__.return_value.read.return_value = b"{}"
                collector.send("https://security.example.invalid", str(credential), None)
                sent = network.call_args.args[0]
                self.assertEqual(sent.get_header("User-agent"), collector.USER_AGENT)
                self.assertNotIn("urllib", collector.USER_AGENT.lower())


if __name__ == "__main__":
    unittest.main()
