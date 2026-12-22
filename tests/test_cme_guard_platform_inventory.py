"""Snapshot synchronization and environment-based CME inventory tests."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from cme_guard import core, platform_inventory, rules, taxonomy_sync
from cme_guard.__main__ import main

ROOT = Path(__file__).resolve().parents[1]


def entry(cid, checks, recipes=None):
    return {"cme_id": cid, "control_name": cid + " name", "verification": {"commands": checks},
            "known_mitigations": recipes or [], "evidence_state": "unquantified"}


def check(platform, command="test-command"):
    return {"platform": platform, "command": command, "expected": "yes"}


def recipe(platform, rid="example"):
    return {"id": rid, "name": "Example", "platform": platform, "precondition": "test -f /x",
            "steps": [{"description": "Example step", "command": "echo enable", "undo": "echo undo",
                       "requires_restart": "service", "reversible": True}], "verify": "test result"}


class PlatformMatchingTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = {"source": {"kind": "directory", "location": "/test"}, "synced_at": "test",
                         "content_sha256": "x", "entries": [
            entry("CME-101", [check("linux"), check("windows")], [recipe("linux"), recipe("any", "general"), recipe("windows", "windows")]),
            entry("CME-102", [check("any")], [recipe("linux")]),
            entry("CME-103", [check("rhel")], [recipe("rhel")]),
            entry("CME-104", [check("linux", "")], [recipe("linux")]),
            entry("CME-105", [check("linux")], [recipe("kubernetes")]),
            entry("CME-106", [check("windows")], [recipe("windows")]),
        ]}
        self.fedora = {"system": "linux", "distribution": "fedora", "version": "45", "verification_platforms": ["linux"]}

    def test_requires_specific_linux_verification_and_filters_recipe_platform(self):
        report = platform_inventory.generate(self.snapshot, self.fedora)
        self.assertEqual([row["cme_id"] for row in report["controls"]], ["CME-101", "CME-105"])
        first = report["controls"][0]
        self.assertEqual([r["id"] for r in first["known_mitigations"]], ["example", "general"])
        self.assertEqual([v["platform"] for v in first["verification"]], ["linux"])
        self.assertEqual(first["status"], "not_checked")
        self.assertEqual(first["known_mitigations"][0]["precondition_status"], "not_checked")
        self.assertEqual(first["known_mitigations"][0]["steps"][0]["command"], "echo enable")
        self.assertNotIn("undo", first["known_mitigations"][0]["steps"][0])
        self.assertEqual(report["controls"][1]["known_mitigations"], [])
        self.assertEqual(report["coverage"]["with_known_mitigations"], 1)

    def test_rhel_specific_metadata_not_assumed_for_fedora(self):
        rhel = dict(self.fedora, distribution="rhel", verification_platforms=["linux", "rhel"])
        rows = platform_inventory.generate(self.snapshot, rhel)["controls"]
        self.assertIn("CME-103", [r["cme_id"] for r in rows])
        self.assertEqual(next(r for r in rows if r["cme_id"] == "CME-103")["known_mitigations"][0]["platform"], "rhel")

    def test_windows_and_macos_do_not_inherit_linux(self):
        env = dict(self.fedora, system="windows", verification_platforms=["windows"])
        self.assertEqual([r["cme_id"] for r in platform_inventory.generate(self.snapshot, env)["controls"]], ["CME-101", "CME-106"])
        env["verification_platforms"] = ["macos"]
        self.assertEqual(platform_inventory.generate(self.snapshot, env)["controls"], [])

    @mock.patch("cme_guard.platform_inventory.platform.system", return_value="Linux")
    @mock.patch("cme_guard.platform_inventory.core.os_release", return_value={"ID": "fedora", "VERSION_ID": "45"})
    def test_detect_fedora(self, _release, _system):
        env = platform_inventory.detect_environment()
        self.assertEqual(env["verification_platforms"], ["linux"])
        self.assertEqual(env["distribution"], "fedora")

    @mock.patch("cme_guard.platform_inventory.platform.system", return_value="Linux")
    @mock.patch("cme_guard.platform_inventory.core.os_release", return_value={"ID": "rocky", "ID_LIKE": "rhel fedora"})
    def test_detect_rhel_family(self, _release, _system):
        self.assertEqual(platform_inventory.detect_environment()["verification_platforms"], ["linux", "rhel"])


class SyncTests(unittest.TestCase):
    def test_local_source_snapshot_and_no_running_commands(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch("subprocess.run", side_effect=AssertionError("command executed")):
            target = Path(directory) / "nested/taxonomy.json"
            written = taxonomy_sync.synchronize(str(ROOT), target)
            reread = taxonomy_sync.read_snapshot(target)
            self.assertEqual(written["entry_count"], len(list((ROOT / "data/entries").glob("CME-*.json"))))
            self.assertEqual(reread["content_sha256"], written["content_sha256"])
            env = {"system": "linux", "distribution": "fedora", "version": "45", "verification_platforms": ["linux"]}
            report = platform_inventory.generate(reread, env)
            self.assertGreater(report["coverage"]["platform_matched"], 50)
            self.assertEqual(next(r for r in report["controls"] if r["cme_id"] == "CME-101")["status"], "not_checked")

    def test_remote_fetch_constructs_exact_validated_urls(self):
        def response(url):
            if url.endswith("/entries.json"):
                return [{"cme_id": "CME-101"}, {"cme_id": "CME-102"}]
            return entry(url.rsplit("/", 1)[-1][:-5], [check("linux")])
        with mock.patch("cme_guard.taxonomy_sync._request_json", side_effect=response) as request:
            entries = taxonomy_sync.fetch_remote("https://example.test/api")
        self.assertEqual([e["cme_id"] for e in entries], ["CME-101", "CME-102"])
        urls = {c.args[0] for c in request.call_args_list}
        self.assertEqual(urls, {"https://example.test/api/entries.json", "https://example.test/api/CME-101.json", "https://example.test/api/CME-102.json"})

    def test_duplicate_invalid_and_path_traversal_ids_rejected(self):
        for index in ([{"cme_id": "CME-101"}, {"cme_id": "CME-101"}], [{"cme_id": "../etc"}]):
            with self.subTest(index=index), mock.patch("cme_guard.taxonomy_sync._request_json", return_value=index), self.assertRaises(core.GuardError):
                taxonomy_sync.fetch_remote("https://example.test/api")
        for source in ("http://example.test/api", "https://x:y@example.test/api", "https://example.test/api?q=1"):
            with self.subTest(source=source), self.assertRaises(core.GuardError):
                taxonomy_sync.fetch_remote(source)

    def test_failed_sync_preserves_existing_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "taxonomy.json"
            taxonomy_sync.synchronize(str(ROOT), path)
            before = path.read_bytes()
            with mock.patch("cme_guard.taxonomy_sync.fetch_remote", side_effect=core.GuardError("bad entry")), self.assertRaises(core.GuardError):
                taxonomy_sync.synchronize("https://example.test/api", path)
            self.assertEqual(path.read_bytes(), before)
            taxonomy_sync.read_snapshot(path)

    def test_corrupt_snapshot_fails_instead_of_using_tampered_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "taxonomy.json"
            taxonomy_sync.synchronize(str(ROOT), path)
            data = json.loads(path.read_text())
            data["entries"][0]["control_name"] = "tampered"
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(core.GuardError, "content changed"):
                taxonomy_sync.read_snapshot(path)

    def test_duplicate_known_mitigation_ids_and_alias_conflicts_fail(self):
        source = entry("CME-101", [check("linux")], [recipe("linux")])
        source["known_mitigations"].append(dict(source["known_mitigations"][0]))
        with self.assertRaisesRegex(core.GuardError, "duplicate"):
            taxonomy_sync.validate_entry(source, "CME-101")
        source["known_mitigations"].pop()
        source["remediation"] = []
        with self.assertRaisesRegex(core.GuardError, "conflicting"):
            taxonomy_sync.validate_entry(source, "CME-101")

    def test_missing_snapshot_explains_sync(self):
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(core.GuardError, "sync"):
            taxonomy_sync.read_snapshot(Path(directory) / "missing.json")


class PlatformCliTests(unittest.TestCase):
    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "cme_guard", *args], cwd=ROOT, capture_output=True, text=True)

    def test_sync_local_and_macos_inventory_uses_snapshot(self):
        # The portable JSON checks run on whatever OS hosts the tests.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "taxonomy.json"
            synced = self.cli("sync", "--source", str(ROOT / "data/entries"), "--state", str(path))
            self.assertEqual(synced.returncode, 0, synced.stderr)
            result = self.cli("inventory", "--state", str(path), "--json")
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["coverage"]["taxonomy_entries"], len(list((ROOT / "data/entries").glob("CME-*.json"))))
            self.assertTrue(all(row["status"] == "not_checked" for row in report["controls"]))
            tags = set(report["environment"]["verification_platforms"])
            self.assertTrue(all(row["platform_match"] == "verification metadata only" for row in report["controls"]))
            self.assertNotIn("entries", report)

    def test_default_command_requires_sync_then_uses_xdg_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            env = {**os.environ, "XDG_DATA_HOME": directory}
            missing = subprocess.run([sys.executable, "-m", "cme_guard"], cwd=ROOT, env=env, capture_output=True, text=True)
            self.assertEqual(missing.returncode, 2)
            self.assertIn("sync", missing.stderr)
            synced = subprocess.run([sys.executable, "-m", "cme_guard", "sync", "--source", str(ROOT)],
                                    cwd=ROOT, env=env, capture_output=True, text=True)
            self.assertEqual(synced.returncode, 0, synced.stderr)
            result = subprocess.run([sys.executable, "-m", "cme_guard"], cwd=ROOT, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Inventory:", result.stdout)
            self.assertIn("Verification commands, recipe preconditions and changes were not run", result.stdout)

    def test_default_summary_hides_controls_without_remediations(self):
        fedora = {"system": "linux", "distribution": "fedora", "version": "45", "verification_platforms": ["linux"]}
        with tempfile.TemporaryDirectory() as directory:
            snapshot = Path(directory) / "taxonomy.json"
            rules.save_rules(rules.compile_rules(str(ROOT), fedora), snapshot)
            with mock.patch("cme_guard.platform_inventory.detect_environment", return_value=fedora):
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    self.assertEqual(main(["inventory", "--state", str(snapshot)]), 0)
                text = stdout.getvalue()
                self.assertIn("CME-101", text)
                self.assertNotIn("CME-102", text)
                self.assertNotIn("Command (not run)", text)
                self.assertNotIn("(0 known mitigations)", text)

                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    self.assertEqual(main(["inventory", "--state", str(snapshot), "--json"]), 0)
                report = json.loads(stdout.getvalue())
                self.assertTrue(report["controls"])
                self.assertTrue(all(row["known_mitigations"] for row in report["controls"]))
                self.assertEqual(report["coverage"]["shown"], report["coverage"]["with_known_mitigations"])
                self.assertGreater(report["coverage"]["without_known_mitigations"], 0)

                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    self.assertEqual(main(["inventory", "--state", str(snapshot), "--all", "--json"]), 0)
                all_report = json.loads(stdout.getvalue())
                self.assertEqual(all_report["coverage"]["shown"], all_report["coverage"]["platform_matched"])
                self.assertTrue(any(not row["known_mitigations"] for row in all_report["controls"]))
                self.assertIn("CME-102", [row["cme_id"] for row in all_report["controls"]])

    def test_details_are_explicit_and_single_cme_can_show_no_recipe(self):
        fedora = {"system": "linux", "distribution": "fedora", "version": "45", "verification_platforms": ["linux"]}
        with tempfile.TemporaryDirectory() as directory:
            snapshot = Path(directory) / "taxonomy.json"
            rules.save_rules(rules.compile_rules(str(ROOT), fedora), snapshot)
            with mock.patch("cme_guard.platform_inventory.detect_environment", return_value=fedora):
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    self.assertEqual(main(["inventory", "--state", str(snapshot), "--cme", "CME-101"]), 0)
                self.assertIn("Command (not run)", stdout.getvalue())
                self.assertIn("sysctl-full-aslr", stdout.getvalue())

                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    self.assertEqual(main(["inventory", "--state", str(snapshot), "--cme", "CME-102"]), 0)
                self.assertIn("Known mitigations: none for matched platform", stdout.getvalue())

                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    self.assertEqual(main(["inventory", "--state", str(snapshot), "--details"]), 0)
                self.assertIn("Command (not run)", stdout.getvalue())
                self.assertNotIn("CME-102 —", stdout.getvalue())

    def test_recipe_without_step_commands_is_not_counted(self):
        snapshot = {"source": {"kind": "directory", "location": "/test"}, "synced_at": "test", "content_sha256": "x",
                    "entries": [entry("CME-101", [check("linux")], [
                        {"id": "empty", "name": "Empty", "platform": "linux", "steps": [{"description": "No command"}]}
                    ])]}
        fedora = {"system": "linux", "distribution": "fedora", "version": "45", "verification_platforms": ["linux"]}
        report = platform_inventory.generate(snapshot, fedora)
        self.assertEqual(report["controls"][0]["known_mitigations"], [])
        self.assertEqual(report["coverage"]["with_known_mitigations"], 0)
        self.assertEqual(report["coverage"]["without_known_mitigations"], 1)

    def test_single_control_not_present_returns_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "taxonomy.json"
            self.assertEqual(self.cli("sync", "--source", str(ROOT), "--state", str(path)).returncode, 0)
            result = self.cli("inventory", "--state", str(path), "--cme", "CME-9999")
            self.assertEqual(result.returncode, 2)
            self.assertIn("not in this platform-filtered inventory", result.stderr)
