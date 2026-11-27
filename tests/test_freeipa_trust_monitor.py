import importlib.util
import subprocess
import unittest
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "tools/freeipa_trust_monitor.py"
spec = importlib.util.spec_from_file_location("freeipa_trust_monitor", MODULE)
monitor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(monitor)


def result(command, code=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(command, code, stdout, stderr)


class TrustMonitorTests(unittest.TestCase):
    def test_healthy(self):
        outputs = {
            ("systemctl", "is-active", "smb"): result("smb", stdout="active\n"),
            ("systemctl", "is-active", "winbind"): result("winbind", stdout="active\n"),
            ("wbinfo", "-t"): result("secret", stdout="checking the trust secret ... succeeded\n"),
            ("wbinfo", "--own-domain"): result("own", stdout="IPA\n"),
            ("wbinfo", "--online-status"): result("online", stdout=(
                "BUILTIN : active connection\nIPA : active connection\nAD : active connection\n"
            )),
        }

        def runner(command, timeout=15):
            if command[0] == "journalctl":
                return result(command, stdout="")
            return outputs[tuple(command)]

        report = monitor.collect(runner)
        self.assertEqual("OK", report["trust_status"])
        self.assertEqual(["AD"], report["trusted_domains"])
        self.assertEqual([], report["failures"])
        self.assertIn("trust_status=OK", monitor.syslog_message(report))

    def test_failed_winbind_and_secret(self):
        def runner(command, timeout=15):
            if command[:2] == ["systemctl", "is-active"]:
                state = "active\n" if command[-1] == "smb" else "failed\n"
                return result(command, 0 if command[-1] == "smb" else 3, stdout=state)
            if command == ["wbinfo", "-t"]:
                return result(command, 1, stderr="failed")
            if command == ["wbinfo", "--own-domain"]:
                return result(command, stdout="IPA\n")
            if command == ["wbinfo", "--online-status"]:
                return result(command, stdout="IPA : active connection\nAD : offline\n")
            return result(command, stdout="")

        report = monitor.collect(runner)
        self.assertEqual("ERROR", report["trust_status"])
        self.assertIn("winbind=failed", report["failures"])
        self.assertIn("trust_secret=failed", report["failures"])
        self.assertIn("domain_AD=offline", report["failures"])

    def test_known_journal_signature_alerts_even_after_recovery(self):
        def runner(command, timeout=15):
            if command[:2] == ["systemctl", "is-active"]:
                return result(command, stdout="active\n")
            if command == ["wbinfo", "-t"]:
                return result(command, stdout="succeeded\n")
            if command == ["wbinfo", "--own-domain"]:
                return result(command, stdout="IPA\n")
            if command == ["wbinfo", "--online-status"]:
                return result(command, stdout="IPA : active connection\nAD : active connection\n")
            return result(command, stdout=(
                "add_trusted_domains_dc: Ignoring WITHIN_FOREST trust\n"
                "dsdb_trust_forest_info_to_lsa(AD) - NT_STATUS_INVALID_PARAMETER\n"
            ))

        report = monitor.collect(runner)
        self.assertEqual("OK", report["current_status"])
        self.assertEqual("ERROR", report["trust_status"])
        self.assertEqual(["WITHIN_FOREST", "FOREST_TRUST_INFO"], report["signatures"])

    def test_self_test_is_explicit_and_non_destructive(self):
        report = monitor.self_test()
        message = monitor.syslog_message(report)
        self.assertTrue(report["test"])
        self.assertEqual("ERROR", report["trust_status"])
        self.assertIn("test=true", message)
        self.assertIn("failures=synthetic_test", message)


if __name__ == "__main__":
    unittest.main()
