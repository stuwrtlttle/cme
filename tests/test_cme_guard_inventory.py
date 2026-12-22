"""Read-only inventory and CVE-assessment tests; no live host changes."""
import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from cme_guard import core, inventory

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "cme_guard/fixtures/inventory.json"


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.observed = inventory.collect_fixture(FIXTURE, "example.service")
        self.report = inventory.make_inventory(self.observed)
        self.by_id = {r["cme_id"]: r for r in self.report["controls"]}

    def test_six_observed_states_and_coverage(self):
        self.assertEqual(self.report["coverage"]["implemented_inspectors"], 6)
        self.assertGreater(self.report["coverage"]["unassessed_entries"], 100)
        expected = {"CME-101": "active", "CME-108": "inactive", "CME-118": "partial",
                    "CME-301": "inactive", "CME-501": "inactive", "CME-707": "configured"}
        self.assertEqual({cid: self.by_id[cid]["status"] for cid in expected}, expected)
        self.assertIn("simulated", self.report["environment"]["source"])
        self.assertIsNone(self.by_id["CME-101"]["evidence"]["kernel.randomize_va_space"]["error"])

    def test_all_taxonomy_entries_not_equated_with_inactive(self):
        self.assertEqual(self.by_id["CME-601"]["status"], "unknown")
        self.assertEqual(self.by_id["CME-601"]["scope"], "unassessed")
        self.assertIsNone(self.by_id["CME-601"]["remediation"])
        self.assertEqual(self.by_id["CME-601"]["unassessed_taxonomy_remediations"][0]["id"], "systemd-syscall-filter")

    def test_no_service_is_unknown_not_inactive(self):
        report = inventory.make_inventory(inventory.collect_fixture(FIXTURE))
        rows = {r["cme_id"]: r for r in report["controls"]}
        for cid in ("CME-501", "CME-707"):
            self.assertEqual(rows[cid]["status"], "unknown")
            self.assertIn("--service", rows[cid]["reason"])
            self.assertEqual(rows[cid]["remediation"]["availability"], "undetermined")

    def test_missing_and_unexpected_values_are_unknown(self):
        for key, value, cid in (("kernel.randomize_va_space", None, "CME-101"),
                                ("kernel.kptr_restrict", "3", "CME-108"),
                                ("selinux.enforce", None, "CME-301"),
                                ("fs.protected_symlinks", "2", "CME-118")):
            with self.subTest(key=key):
                observed = copy.deepcopy(self.observed)
                observed["values"][key]["value"] = value
                report = inventory.make_inventory(observed)
                row = next(r for r in report["controls"] if r["cme_id"] == cid)
                self.assertEqual(row["status"], "unknown")
                self.assertEqual(row["remediation"]["availability"], "undetermined")

    def test_unsupported_platform_never_evaluated(self):
        observed = copy.deepcopy(self.observed)
        observed["os_id"] = "other"
        report = inventory.make_inventory(observed)
        for row in report["controls"]:
            self.assertEqual(row["status"], "unknown")

    def test_fixture_service_mismatch_rejected(self):
        with self.assertRaises(core.GuardError):
            inventory.collect_fixture(FIXTURE, "different.service")

    def test_pinned_entry_changes_only_disable_that_binding(self):
        catalog = inventory.load_catalog()
        entries = inventory.load_entries()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dest = root / "data/entries"
            shutil.copytree(ROOT / "data/entries", dest)
            source = dest / "CME-101.json"
            source.write_text(source.read_text() + " ")
            report = inventory.make_inventory(self.observed, root=root)
            rows = {row["cme_id"]: row for row in report["controls"]}
            self.assertEqual(rows["CME-101"]["status"], "unknown")
            self.assertIsNone(rows["CME-101"]["remediation"])
            self.assertIn("changed", rows["CME-101"]["reason"])
            self.assertEqual(rows["CME-108"]["status"], "inactive")
            self.assertFalse(inventory.entry_current("CME-101", catalog["CME-101"], entries["CME-101"], root=root))

    def test_catalog_rejects_handler_injection(self):
        data = json.loads(inventory.CATALOG.read_text())
        data["controls"][0]["handler"] = "run_shell"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "catalog.json"
            path.write_text(json.dumps(data))
            with self.assertRaises(core.GuardError):
                inventory.load_catalog(path)

    @mock.patch("cme_guard.inventory.Path.exists", return_value=True)
    @mock.patch("cme_guard.inventory.core.os_release", return_value={"ID": "fedora", "VERSION_ID": "45"})
    @mock.patch("cme_guard.inventory._read_value", return_value={"value": "2", "error": None})
    def test_container_scope_is_reported_and_not_host_attestation(self, _read, _release, _exists):
        result = inventory.collect_live()
        self.assertEqual(result["container"], "detected")
        self.assertIn("container results do not inventory the host", inventory.make_inventory(result)["scope_warning"])


class AssessmentTests(unittest.TestCase):
    def setUp(self):
        observed = inventory.collect_fixture(FIXTURE, "example.service")
        self.report = inventory.make_inventory(observed)

    def test_caller_mappings_are_unverified_and_no_numeric_risk_claim(self):
        assessment = inventory.make_assessment("cve-2024-21626", ["CME-301", "CME-501", "CME-707"], self.report)
        self.assertEqual(assessment["cve"], "CVE-2024-21626")
        self.assertEqual(len(assessment["controls"]), 3)
        for row in assessment["controls"]:
            self.assertIn("user-supplied", row["cve_relationship"])
            self.assertEqual(row["vulnerability_applicability"], "unknown")
            self.assertEqual(row["risk_impact"]["specific_to_cve"], "unknown")
            self.assertIsNone(row["risk_impact"]["quantitative_reduction"])
            self.assertTrue(row["risk_impact"]["conditional_mechanism"])
            self.assertIn("informational only", row["remediation"]["execution"])

    def test_unimplemented_cme_does_not_claim_applicability(self):
        row = inventory.make_assessment("CVE-2024-21626", ["CME-601"], self.report)["controls"][0]
        self.assertEqual(row["status"], "unknown")
        self.assertIsNone(row["risk_impact"]["conditional_mechanism"])
        self.assertIsNone(row["remediation"])
        self.assertTrue(row["unassessed_taxonomy_remediations"])

    def test_invalid_cve_or_cme_rejected_and_ids_deduplicated(self):
        for cve, ids in (("foo", ["CME-101"]), ("CVE-2024-12", ["CME-101"]),
                         ("CVE-2024-21626", ["CME-9999"]), ("CVE-2024-21626", [])):
            with self.subTest(cve=cve, ids=ids), self.assertRaises(core.GuardError):
                inventory.make_assessment(cve, ids, self.report)
        rows = inventory.make_assessment("CVE-2024-21626", ["cme-101", "CME-101"], self.report)["controls"]
        self.assertEqual(len(rows), 1)

    def test_no_optimistic_claim_when_cme_entry_is_stale(self):
        report = copy.deepcopy(self.report)
        row = next(r for r in report["controls"] if r["cme_id"] == "CME-101")
        row.update(status="unknown", reason="Taxonomy entry changed", potential_effect=None, remediation=None)
        assessed = inventory.make_assessment("CVE-2024-21626", ["CME-101"], report)["controls"][0]
        self.assertIsNone(assessed["risk_impact"]["conditional_mechanism"])
        self.assertIsNone(assessed["remediation"])


class InventoryCliTests(unittest.TestCase):
    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "cme_guard", *args], cwd=ROOT,
                              capture_output=True, text=True, check=False)

    def test_inventory_and_assessment_with_fixture(self):
        result = self.cli("posture", "--fixture", str(FIXTURE), "--service", "example.service", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["coverage"]["implemented_inspectors"], 6)
        result = self.cli("assess", "CVE-2024-21626", "--cme", "CME-101", "CME-501",
                          "--service", "example.service", "--fixture", str(FIXTURE), "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(json.loads(result.stdout)["controls"]), 2)

    def test_human_report_shows_values_and_both_remediation_directions(self):
        result = self.cli("assess", "CVE-2024-21626", "--cme", "CME-101", "--fixture", str(FIXTURE))
        self.assertEqual(result.returncode, 0)
        for text in ("kernel.randomize_va_space=2", "Enable:", "Disable / rollback:", "risk reduction: unknown"):
            self.assertIn(text, result.stdout)

    def test_invalid_cve_and_cme_exit_nonzero(self):
        for args in (("assess", "bad", "--cme", "CME-101"),
                     ("assess", "CVE-2024-21626", "--cme", "CME-9999")):
            result = self.cli(*args, "--fixture", str(FIXTURE))
            self.assertEqual(result.returncode, 2)
