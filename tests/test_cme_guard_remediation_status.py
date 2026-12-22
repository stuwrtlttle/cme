"""Remediation status is optional, scoped, bounded and evidence-backed."""
import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from cme_guard import platform_inventory, remediation_status, rules, structured_verification, taxonomy_sync
from cme_guard.__main__ import main

ROOT = Path(__file__).resolve().parents[1]
FEDORA = {"system": "linux", "distribution": "fedora", "version": "45", "verification_platforms": ["linux"]}


def entry(cid):
    return json.loads((ROOT / "data/entries" / f"{cid}.json").read_text())


def values(mapping):
    return lambda path: (mapping.get(path), None if path in mapping else "missing")


class RecipeStatusTests(unittest.TestCase):
    def status(self, cid, recipe, mapping, e=None):
        with mock.patch("cme_guard.remediation_status.read_probe", side_effect=values(mapping)):
            return remediation_status.evaluate_recipe(cid, recipe, e or entry(cid), FEDORA, "now")

    def test_binding_hashes_match_current_taxonomy(self):
        for (cid, _), binding in remediation_status.BINDINGS.items():
            with self.subTest(cid=cid):
                self.assertEqual(remediation_status.canonical_digest(entry(cid)), binding["digest"])

    def test_single_sysctl_enabled_disabled_partial_unknown(self):
        path = "/proc/sys/kernel/randomize_va_space"
        for value, state in (("2", "enabled"), ("0", "disabled"), ("1", "partial"), ("9", "unknown")):
            with self.subTest(value=value):
                status = self.status("CME-101", "sysctl-full-aslr", {path: value})
                self.assertEqual(status["state"], state)
                self.assertEqual(status["evidence"][0]["value"], value)
                self.assertIn("persistence", status["scope"])
        self.assertEqual(self.status("CME-101", "sysctl-full-aslr", {})["state"], "unknown")

    def test_kptr_higher_restriction_is_enabled(self):
        path = "/proc/sys/kernel/kptr_restrict"
        for value, state in (("0", "disabled"), ("1", "enabled"), ("2", "enabled"), ("3", "unknown")):
            self.assertEqual(self.status("CME-108", "sysctl-kptr-restrict", {path: value})["state"], state)

    def test_multiprobe_requires_all_values_and_reports_partial(self):
        paths = [p[0] for p in remediation_status.BINDINGS[("CME-118", "sysctl-protected-links")]["probes"]]
        sample = dict(zip(paths, ["1", "1", "1", "2"]))
        self.assertEqual(self.status("CME-118", "sysctl-protected-links", sample)["state"], "partial")
        self.assertEqual(self.status("CME-118", "sysctl-protected-links", dict.fromkeys(paths, "0"))["state"], "disabled")
        sample[paths[2]] = "2"
        self.assertEqual(self.status("CME-118", "sysctl-protected-links", sample)["state"], "enabled")
        del sample[paths[3]]
        self.assertEqual(self.status("CME-118", "sysctl-protected-links", sample)["state"], "unknown")

    def test_user_namespace_zero_vs_nonzero(self):
        path = "/proc/sys/user/max_user_namespaces"
        for value, state in (("0", "enabled"), ("12345", "disabled"), ("bad", "unknown"), ("9" * 21, "unknown")):
            self.assertEqual(self.status("CME-604", "sysctl-max-user-namespaces", {path: value})["state"], state)

    def test_bpf_two_is_partial_for_specific_one_way_recipe(self):
        mapping = {"/proc/sys/kernel/unprivileged_bpf_disabled": "2", "/proc/sys/net/core/bpf_jit_harden": "2"}
        self.assertEqual(self.status("CME-603", "sysctl-bpf-hardening", mapping)["state"], "partial")
        mapping["/proc/sys/kernel/unprivileged_bpf_disabled"] = "1"
        self.assertEqual(self.status("CME-603", "sysctl-bpf-hardening", mapping)["state"], "enabled")

    def test_all_twelve_network_values_required(self):
        binding = remediation_status.BINDINGS[("CME-903", "sysctl-network-hardening")]
        mapping = {path: next(iter(enabled)) for path, enabled, _, _ in binding["probes"]}
        self.assertEqual(len(mapping), 12)
        self.assertEqual(self.status("CME-903", "sysctl-network-hardening", mapping)["state"], "enabled")
        mapping["/proc/sys/net/ipv4/tcp_syncookies"] = "2"
        self.assertEqual(self.status("CME-903", "sysctl-network-hardening", mapping)["state"], "partial")
        del mapping["/proc/sys/net/ipv6/conf/all/accept_redirects"]
        self.assertEqual(self.status("CME-903", "sysctl-network-hardening", mapping)["state"], "unknown")

    def test_stale_unsupported_and_wrong_platform_are_unknown_without_reading(self):
        changed = copy.deepcopy(entry("CME-101"))
        changed["description"] = "changed"
        with mock.patch("cme_guard.remediation_status.read_probe") as read:
            stale = remediation_status.evaluate_recipe("CME-101", "sysctl-full-aslr", changed, FEDORA, "now")
            self.assertEqual(stale["state"], "unknown")
            self.assertIn("changed", stale["reason"])
            unsupported = remediation_status.evaluate_recipe("CME-101", "other", changed, FEDORA, "now")
            self.assertEqual(unsupported["state"], "unknown")
            mac = remediation_status.evaluate_recipe("CME-101", "sysctl-full-aslr", entry("CME-101"), {"system": "macos"}, "now")
            self.assertEqual(mac["state"], "unknown")
            read.assert_not_called()


class StatusCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.snapshot = Path(self.temp.name) / "taxonomy.json"
        rules.save_rules(rules.compile_rules(str(ROOT), FEDORA), self.snapshot)

    def run_main(self, *args):
        stdout = io.StringIO()
        with mock.patch("cme_guard.platform_inventory.detect_environment", return_value=FEDORA), contextlib.redirect_stdout(stdout):
            code = main(["inventory", "--state", str(self.snapshot), *args])
        self.assertEqual(code, 0)
        return stdout.getvalue()

    def test_default_is_compact_and_does_not_probe(self):
        with mock.patch("cme_guard.structured_verification.read_sysctl", side_effect=AssertionError("unexpected probe")):
            text = self.run_main()
        self.assertIn("CME-101", text)
        self.assertNotIn("CME-102", text)
        self.assertNotIn("Command (not run)", text)
        self.assertNotIn("(0 known mitigations)", text)
        self.assertNotIn("Known mitigation status:", text)

    def test_status_reports_per_recipe_and_unknown_without_executing_commands(self):
        mapping = {"/proc/sys/kernel/randomize_va_space": "2"}
        with mock.patch("cme_guard.structured_verification.read_sysctl", side_effect=lambda key: values(mapping)("/proc/sys/" + key.replace(".", "/"))), \
             mock.patch("subprocess.run", side_effect=AssertionError("must not execute shell commands")):
            report = json.loads(self.run_main("--status", "--json"))
        rows = {r["cme_id"]: r for r in report["controls"]}
        self.assertTrue(all(r["known_mitigations"] for r in report["controls"]))
        self.assertEqual(rows["CME-101"]["known_mitigations"][0]["status_check"]["state"], "enabled")
        self.assertEqual(rows["CME-501"]["known_mitigations"][0]["status_check"]["state"], "unknown")
        self.assertGreater(report["mitigation_status"]["counts"]["unknown"], 0)

    def test_status_automatically_analyses_every_selected_mitigation(self):
        mapping = {"/proc/sys/kernel/randomize_va_space": "2"}
        with mock.patch("cme_guard.structured_verification.read_sysctl", side_effect=lambda key: values(mapping)("/proc/sys/" + key.replace(".", "/"))), \
             mock.patch("cme_guard.structured_verification.evaluate", wraps=structured_verification.evaluate) as check:
            report = json.loads(self.run_main("--status", "--json"))
        mitigations = [item for control in report["controls"] for item in control["known_mitigations"]]
        self.assertTrue(all("status_check" in item for item in mitigations))
        self.assertEqual(sum(report["mitigation_status"]["counts"].values()), len(mitigations))
        self.assertEqual(check.call_count, len(mitigations))
        self.assertGreater(check.call_count, 50)

    def test_human_summary_status_and_specific_details(self):
        mapping = {"/proc/sys/kernel/randomize_va_space": "0"}
        with mock.patch("cme_guard.structured_verification.read_sysctl", side_effect=lambda key: values(mapping)("/proc/sys/" + key.replace(".", "/"))):
            summary = self.run_main("--status")
            detail = self.run_main("--status", "--cme", "CME-101")
        self.assertIn("sysctl-full-aslr: DISABLED", summary)
        self.assertIn("Status: DISABLED", detail)
        self.assertIn("/proc/sys/kernel/randomize_va_space: 0", detail)
        self.assertIn("Command (not run)", detail)

    def test_all_includes_no_recipe_controls_and_details(self):
        report = json.loads(self.run_main("--all", "--status", "--json"))
        self.assertIn("CME-102", [r["cme_id"] for r in report["controls"]])
        self.assertTrue(any(not r["known_mitigations"] for r in report["controls"]))
        detail = self.run_main("--details")
        self.assertIn("Command (not run)", detail)
        self.assertNotIn("CME-102 —", detail)
