"""Tests for the read-only CME Guard proof of concept (stdlib only)."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from cme_guard import core

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "cme_guard/fixtures/example.json"


class CatalogTests(unittest.TestCase):
    def test_source_binding_and_unquantified_evidence(self):
        item, entry = core.load_candidate()
        self.assertEqual(item["remediation_id"], "systemd-protect-system")
        self.assertEqual(entry["cme_id"], "CME-501")
        self.assertEqual(entry["evidence_state"], "unquantified")

    def test_changed_taxonomy_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "data/entries/CME-501.json"
            source.parent.mkdir(parents=True)
            source.write_text('{}')
            with self.assertRaisesRegex(core.GuardError, "changed since"):
                core.load_candidate(root=root)

    def test_catalog_cannot_choose_other_file_or_handler(self):
        data = json.loads(core.CATALOG.read_text())
        data["candidates"][0]["handler"] = "execute_anything"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "catalog.json"
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(core.GuardError, "binding"):
                core.load_candidate(catalog=path)

    def test_invalid_catalog_fields_report_errors(self):
        data = json.loads(core.CATALOG.read_text())
        del data["candidates"][0]["operator_checks"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "catalog.json"
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(core.GuardError, "operator_checks"):
                core.load_candidate(catalog=path)


class InspectionTests(unittest.TestCase):
    def setUp(self):
        self.item, self.entry = core.load_candidate()
        self.observed = core.inspect_fixture("example.service", FIXTURE)

    def report(self):
        return core.build_report("example.service", self.item, self.entry, self.observed)

    def test_fixture_is_explicit_and_candidate_never_applied(self):
        report = self.report()
        self.assertIn("simulated", report["scope"]["observation_source"])
        self.assertEqual(report["candidate"]["state"], "candidate_to_test")
        self.assertIn("ProtectSystem=strict", report["candidate"]["fragment"])
        self.assertEqual(report["observation"]["runtime_effect"], "unknown")
        self.assertEqual(report["observation"]["configuration_owner"], "unknown")

    def test_already_configured_is_not_a_runtime_or_safety_claim(self):
        self.observed["systemctl"]["ProtectSystem"] = "strict"
        report = self.report()
        self.assertEqual(report["candidate"]["state"], "already_configured")
        self.assertIsNone(report["candidate"]["fragment"])
        self.assertEqual(report["observation"]["runtime_effect"], "unknown")

    def test_missing_or_unloaded_information_is_unknown(self):
        for prop, val in (("ProtectSystem", ""), ("ProtectSystem", "unexpected"), ("LoadState", "not-found")):
            with self.subTest(prop=prop, val=val):
                original = self.observed["systemctl"][prop]
                self.observed["systemctl"][prop] = val
                report = self.report()
                self.assertEqual(report["candidate"]["state"], "unknown")
                self.assertIsNone(report["candidate"]["fragment"])
                self.observed["systemctl"][prop] = original

    def test_platform_mismatch_is_unknown(self):
        self.observed["os_id"] = "not-fedora"
        self.assertEqual(self.report()["candidate"]["state"], "unknown")

    def test_invalid_units_rejected(self):
        for unit in ("-x.service", "x;id.service", "x.service\n", "../../x.service", "x@.service", "x.socket"):
            with self.subTest(unit=unit), self.assertRaises(core.GuardError):
                core.validate_unit(unit)
        core.validate_unit("httpd@blue.service")

    def test_fixture_cannot_be_mistaken_for_another_service(self):
        with self.assertRaisesRegex(core.GuardError, "requested service"):
            core.inspect_fixture("other.service", FIXTURE)

    @mock.patch("cme_guard.core.os_release", return_value={"ID": "fedora", "VERSION_ID": "45"})
    @mock.patch("cme_guard.core.subprocess.run")
    def test_live_is_a_bounded_read_only_systemctl_call(self, run, _release):
        run.return_value = subprocess.CompletedProcess([], 0, "Id=example.service\nLoadState=loaded\nProtectSystem=no\n", "")
        result = core.inspect_live("example.service")
        args = run.call_args.args[0]
        self.assertEqual(args[:2], ["systemctl", "show"])
        self.assertEqual(args[-2:], ["--", "example.service"])
        self.assertNotIn("shell", run.call_args.kwargs)
        self.assertEqual(run.call_args.kwargs["timeout"], 10)
        self.assertEqual(result["systemctl"]["ProtectSystem"], "no")

    @mock.patch("cme_guard.core.os_release", return_value={"ID": "fedora", "VERSION_ID": "45"})
    @mock.patch("cme_guard.core.subprocess.run", side_effect=FileNotFoundError("systemctl"))
    def test_systemctl_missing_is_unknown(self, _run, _release):
        self.observed = core.inspect_live("example.service")
        report = self.report()
        self.assertEqual(report["candidate"]["state"], "unknown")
        self.assertIn("unavailable", report["observation"]["error"])

    @mock.patch("cme_guard.core.os_release", return_value={"ID": "fedora", "VERSION_ID": "45"})
    @mock.patch("cme_guard.core.subprocess.run", side_effect=subprocess.TimeoutExpired("systemctl", 10))
    def test_timeout_is_unknown(self, _run, _release):
        self.observed = core.inspect_live("example.service")
        self.assertEqual(self.report()["candidate"]["state"], "unknown")


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "cme_guard", *args], cwd=ROOT,
                              capture_output=True, text=True, check=False)

    def test_catalog_and_fixture_json(self):
        catalog = self.run_cli("catalog")
        self.assertEqual(catalog.returncode, 0)
        self.assertIn("CME-501", catalog.stdout)
        result = self.run_cli("inspect", "example.service", "--fixture", str(FIXTURE), "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["candidate"]["state"], "candidate_to_test")

    def test_invalid_service_fails(self):
        result = self.run_cli("inspect", "not-a-unit")
        self.assertEqual(result.returncode, 2)
        self.assertIn("concrete", result.stderr)


if __name__ == "__main__":
    unittest.main()
