"""Automatic CVE-to-CME discovery must distinguish advisory and CWE leads."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock
from urllib.error import HTTPError, URLError

from cme_guard import core, discovery, inventory
from cme_guard.__main__ import main

ROOT = Path(__file__).resolve().parents[1]
CVE_FIXTURE = ROOT / "cme_guard/fixtures/cve-2024-21626.json"
INVENTORY_FIXTURE = ROOT / "cme_guard/fixtures/inventory.json"


class FakeResponse:
    def __init__(self, data):
        self.data = data
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False
    def read(self, size):
        return self.data[:size]


class CVERecordTests(unittest.TestCase):
    def setUp(self):
        self.record = json.loads(CVE_FIXTURE.read_text())

    def test_cna_and_adp_cwes_keep_provider_provenance(self):
        weak = discovery.weaknesses(self.record)
        self.assertEqual([(w["cwe_id"], w["provider"]) for w in weak],
                         [("CWE-403", "example-fixture-cna"), ("CWE-668", "example-fixture-cna"),
                          ("CWE-200", "example-fixture-redhat")])

    def test_non_cwe_and_untrusted_control_characters_are_not_interpreted(self):
        cna = self.record["containers"]["cna"]
        cna["providerMetadata"]["shortName"] = "source\x1b[31m"
        cna["problemTypes"].append({"descriptions": [{"cweId": "CWE-Other"}, {"cweId": None}, {"description": "CWE-787"}]})
        weak = discovery.weaknesses(self.record)
        self.assertNotIn("CWE-787", [w["cwe_id"] for w in weak])
        self.assertNotIn("\x1b", weak[0]["provider"])

    def test_validates_id_and_published_state(self):
        for change in ({"cveId": "CVE-2024-0000", "state": "PUBLISHED"},
                       {"cveId": 123, "state": "PUBLISHED"},
                       {"cveId": "CVE-2024-21626", "state": "REJECTED"}):
            with self.subTest(change=change):
                record = dict(self.record, cveMetadata=change)
                with self.assertRaises(core.GuardError):
                    discovery.validate_record(record, "CVE-2024-21626")

    @mock.patch("cme_guard.discovery.urlopen")
    def test_live_fetch_only_sends_cve_identifier_to_official_endpoint(self, urlopen):
        urlopen.return_value = FakeResponse(json.dumps(self.record).encode())
        data = discovery.fetch_record("cve-2024-21626")
        self.assertEqual(data["cveMetadata"]["cveId"], "CVE-2024-21626")
        request = urlopen.call_args.args[0]
        self.assertEqual(request.full_url, "https://cveawg.mitre.org/api/cve/CVE-2024-21626")
        self.assertIsNone(request.data)
        self.assertEqual(urlopen.call_args.kwargs["timeout"], 12)

    @mock.patch("cme_guard.discovery.urlopen")
    def test_http_not_found_is_not_treated_as_network_fallback(self, urlopen):
        urlopen.side_effect = HTTPError("https://example.test", 404, "Not found", {}, None)
        with self.assertRaises(core.GuardError) as exc:
            discovery.fetch_record("CVE-2024-21626")
        self.assertNotIsInstance(exc.exception, discovery.RecordUnavailable)

    @mock.patch("cme_guard.discovery.urlopen")
    def test_record_size_limit(self, urlopen):
        urlopen.return_value = FakeResponse(b" " * (discovery.MAX_RECORD_BYTES + 1))
        with self.assertRaisesRegex(core.GuardError, "size limit"):
            discovery.fetch_record("CVE-2024-21626")

    @mock.patch("cme_guard.discovery.urlopen")
    def test_local_record_never_calls_network(self, urlopen):
        _, source = discovery.get_record("CVE-2024-21626", CVE_FIXTURE)
        self.assertIn("not independently verified", source)
        urlopen.assert_not_called()


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.record, self.source = discovery.get_record("CVE-2024-21626", CVE_FIXTURE)
        observed = inventory.collect_fixture(INVENTORY_FIXTURE)
        self.inv = inventory.make_inventory(observed)

    def test_advisory_lead_first_and_weakness_candidates_are_distinct(self):
        result = discovery.discover("CVE-2024-21626", self.record, self.source, self.inv)
        rows = result["controls"]
        self.assertEqual(rows[0]["cme_id"], "CME-301")
        advisory = rows[0]["discovery_matches"][0]
        self.assertEqual(advisory["type"], "curated_vendor_advisory")
        self.assertIn("RHEL/OpenShift", advisory["conditions"])
        weakness = next(row for row in rows if row["cme_id"] == "CME-108")
        self.assertIn("weakness-based", weakness["cve_relationship"])
        self.assertEqual(weakness["discovery_matches"][0]["cwe_id"], "CWE-200")
        self.assertEqual(weakness["status"], "inactive")
        for row in rows:
            self.assertEqual(row["risk_impact"]["specific_to_cve"], "unknown")
            self.assertIsNone(row["risk_impact"]["quantitative_reduction"])
            self.assertEqual(row["vulnerability_applicability"], "unknown")

    def test_cwe_match_without_curated_link_does_not_claim_exact_cve_effect(self):
        record = {"dataType": "CVE_RECORD", "cveMetadata": {"cveId": "CVE-2024-9999", "state": "PUBLISHED"},
                  "containers": {"cna": {"problemTypes": [{"descriptions": [{"cweId": "CWE-787"}]}]}}}
        result = discovery.discover("CVE-2024-9999", record, "fixture", self.inv)
        row = next(r for r in result["controls"] if r["cme_id"] == "CME-101")
        self.assertEqual(row["status"], "active")
        self.assertEqual(row["discovery_matches"][0]["type"], "cwe_relationship")
        self.assertIn("not established", row["cve_relationship"])
        self.assertIsNone(row["risk_impact"]["quantitative_reduction"])

    def test_no_mappings_is_not_a_safe_verdict(self):
        record = {"dataType": "CVE_RECORD", "cveMetadata": {"cveId": "CVE-2024-9999", "state": "PUBLISHED"},
                  "containers": {"cna": {}}}
        result = discovery.discover("CVE-2024-9999", record, "fixture", self.inv)
        self.assertEqual(result["controls"], [])
        self.assertEqual(result["discovery"]["status"], "no_candidates_found")
        self.assertIn("not confirmed", result["notice"])

    def test_record_mismatch_and_invalid_cve_fail(self):
        with self.assertRaises(core.GuardError):
            discovery.discover("CVE-2024-9999", self.record, self.source, self.inv)
        for cve in ("../CVE-2024-21626", "CVE-2024-12", "bad"):
            with self.assertRaises(core.GuardError):
                discovery.normalize_cve(cve)

    def test_network_outage_known_mapping_is_explicitly_incomplete(self):
        with mock.patch("cme_guard.discovery.urlopen", side_effect=URLError("offline")):
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = main(["CVE-2024-21626", "--fixture", str(INVENTORY_FIXTURE), "--json"])
        self.assertEqual(code, 0)
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["discovery"]["status"], "incomplete")
        self.assertIn("offline", result["discovery"]["record_error"])
        self.assertEqual([r["cme_id"] for r in result["controls"]], ["CME-301"])

    def test_network_outage_unknown_mapping_returns_error(self):
        with mock.patch("cme_guard.discovery.urlopen", side_effect=URLError("offline")):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = main(["CVE-2024-9999", "--fixture", str(INVENTORY_FIXTURE)])
        self.assertEqual(code, 2)
        self.assertIn("no local CVE-specific mapping", stderr.getvalue())

    def test_rejected_record_does_not_fall_back_to_old_mapping(self):
        record = dict(self.record, cveMetadata={"cveId": "CVE-2024-21626", "state": "REJECTED"})
        with mock.patch("cme_guard.discovery.urlopen", return_value=FakeResponse(json.dumps(record).encode())):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = main(["CVE-2024-21626", "--fixture", str(INVENTORY_FIXTURE)])
        self.assertEqual(code, 2)
        self.assertIn("not published", stderr.getvalue())

    def test_cve_only_cli_supports_offline_fixtures(self):
        result = subprocess.run([sys.executable, "-m", "cme_guard", "CVE-2024-21626", "--cve-record",
                                 str(CVE_FIXTURE), "--fixture", str(INVENTORY_FIXTURE), "--json"],
                                cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["controls"][0]["cme_id"], "CME-301")
        self.assertIn("simulated", report["environment"]["source"])
