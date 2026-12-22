"""Opt-in integration test for the disposable Fedora/systemd container only."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.environ.get("CME_GUARD_INTEGRATION") == "1", "requires disposable Fedora systemd container")
class FedoraSystemdIntegrationTests(unittest.TestCase):
    def cli(self, service):
        return subprocess.run([sys.executable, "-m", "cme_guard", "inspect", service, "--json"],
                              cwd=ROOT, capture_output=True, text=True, check=False)

    def state(self):
        return subprocess.run(["systemctl", "show", "--property=Id", "--property=LoadState",
                               "--property=ActiveState", "--property=MainPID", "--property=ProtectSystem",
                               "--", "guard-demo.service"], capture_output=True, text=True,
                              check=True).stdout

    def test_running_service_is_observed_without_changing_it(self):
        before = self.state()
        self.assertIn("ActiveState=active", before)
        result = self.cli("guard-demo.service")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["scope"]["observation_source"], "live")
        self.assertEqual(report["scope"]["platform"]["id"], "fedora")
        self.assertEqual(report["candidate"]["state"], "candidate_to_test")
        self.assertEqual(report["control"]["evidence_state"], "unquantified")
        self.assertEqual(report["observation"]["runtime_effect"], "unknown")
        self.assertEqual(self.state(), before)

    def test_live_inventory_and_conditional_assessment(self):
        before = self.state()
        result = subprocess.run([sys.executable, "-m", "cme_guard", "posture", "--service",
                                 "guard-demo.service", "--json"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["environment"]["source"], "live")
        self.assertEqual(report["environment"]["container"], "detected")
        self.assertEqual(report["coverage"]["implemented_inspectors"], 6)
        rows = {row["cme_id"]: row for row in report["controls"]}
        actual_aslr = Path("/proc/sys/kernel/randomize_va_space").read_text().strip()
        self.assertEqual(rows["CME-101"]["evidence"]["kernel.randomize_va_space"]["value"], actual_aslr)
        self.assertEqual(rows["CME-501"]["status"], "inactive")
        self.assertEqual(rows["CME-707"]["status"], "inactive")
        assessed = subprocess.run([sys.executable, "-m", "cme_guard", "assess", "CVE-2024-21626", "--cme",
                                   "CME-101", "CME-501", "--service", "guard-demo.service", "--json"],
                                  cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(assessed.returncode, 0, assessed.stderr)
        assessment = json.loads(assessed.stdout)
        self.assertEqual(len(assessment["controls"]), 2)
        for row in assessment["controls"]:
            self.assertEqual(row["risk_impact"]["specific_to_cve"], "unknown")
            self.assertIsNone(row["risk_impact"]["quantitative_reduction"])
        self.assertEqual(self.state(), before)

    def test_cve_only_discovery_without_a_service(self):
        result = subprocess.run([sys.executable, "-m", "cme_guard", "CVE-2024-21626", "--cve-record",
                                 "cme_guard/fixtures/cve-2024-21626.json", "--json"],
                                cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["environment"]["source"], "live")
        self.assertEqual(report["controls"][0]["cme_id"], "CME-301")
        self.assertEqual(report["controls"][0]["risk_impact"]["specific_to_cve"], "unknown")
        self.assertIn("CWE-200", [w["cwe_id"] for w in report["discovery"]["weaknesses"]])

    def test_sync_and_platform_filtered_inventory_with_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            snapshot = str(Path(directory) / "taxonomy.json")
            synced = subprocess.run(["cme-guard", "sync", "--source", "data/entries", "--state", snapshot],
                                    cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(synced.returncode, 0, synced.stderr)
            output = subprocess.run([sys.executable, "-m", "cme_guard", "inventory", "--state", snapshot, "--json"],
                                    cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(output.returncode, 0, output.stderr)
            report = json.loads(output.stdout)
            self.assertEqual(report["environment"]["system"], "linux")
            self.assertEqual(report["environment"]["distribution"], "fedora")
            self.assertEqual(report["environment"]["verification_platforms"], ["linux"])
            self.assertGreater(report["coverage"]["platform_matched"], 50)
            control = next(r for r in report["controls"] if r["cme_id"] == "CME-101")
            self.assertEqual(control["status"], "not_checked")
            self.assertEqual([r["id"] for r in control["known_mitigations"]], ["sysctl-full-aslr"])
            self.assertIn("kernel.randomize_va_space=2", control["known_mitigations"][0]["steps"][0]["command"])
            self.assertTrue(all(row["platform_match"] == "verification metadata only" for row in report["controls"]))
            self.assertNotIn("entries", report)
            self.assertGreaterEqual(report["generation"]["ready"], 13)
            self.assertTrue(all(r["platform"] in ("linux", "any") for row in report["controls"] for r in row["known_mitigations"]))
            detailed = subprocess.run(["cme-guard", "inventory", "--state", snapshot, "--cme", "CME-101"],
                                      cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(detailed.returncode, 0, detailed.stderr)
            self.assertIn("sysctl-full-aslr", detailed.stdout)
            self.assertIn("kernel.randomize_va_space=2", detailed.stdout)
            self.assertNotIn("windows-exploit-protection-aslr", detailed.stdout)

            compact = subprocess.run(["cme-guard", "inventory", "--state", snapshot], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(compact.returncode, 0, compact.stderr)
            self.assertIn("CME-101", compact.stdout)
            self.assertNotIn("CME-102 —", compact.stdout)
            self.assertNotIn("Command (not run)", compact.stdout)
            self.assertNotIn("(0 known mitigations)", compact.stdout)

            status = subprocess.run(["cme-guard", "inventory", "--state", snapshot, "--status", "--json"],
                                    cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(status.returncode, 0, status.stderr)
            status_report = json.loads(status.stdout)
            aslr = next(r for r in status_report["controls"] if r["cme_id"] == "CME-101")
            actual = Path("/proc/sys/kernel/randomize_va_space").read_text().strip()
            expected = {"0": "disabled", "1": "partial", "2": "enabled"}.get(actual, "unknown")
            self.assertEqual(aslr["known_mitigations"][0]["status_check"]["state"], expected)
            self.assertGreater(status_report["mitigation_status"]["counts"]["unknown"], 0)
            self.assertTrue(all(row["known_mitigations"] for row in status_report["controls"]))

    def test_missing_service_is_unknown(self):
        result = self.cli("guard-no-such-test-unit.service")
        self.assertEqual(result.returncode, 2)
        report = json.loads(result.stdout)
        self.assertEqual(report["candidate"]["state"], "unknown")
        self.assertIsNone(report["candidate"]["fragment"])
