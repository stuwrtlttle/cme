"""Structured systemd_property probe: readiness validation and read-only evaluation."""
import json
from pathlib import Path
import unittest
from unittest import mock

from cme_guard import structured_verification as sv

ROOT = Path(__file__).resolve().parents[1]
LINUX = {"system": "linux", "targets": {"service": "nginx.service"}}


def spec(scope="service", prop="ProtectSystem", target="service",
         enabled=("strict",), disabled=("no",), partial=None, target_inputs=None):
    check = {"id": "c1", "probe": {"type": "systemd_property", "property": prop, "target_input": target},
             "enabled": {"values": list(enabled)}, "disabled": {"values": list(disabled)}, "otherwise": "unknown"}
    if partial:
        check["partial"] = {"values": list(partial)}
    ti = target_inputs if target_inputs is not None else [
        {"name": "service", "kind": "service", "required": True, "description": "unit under test"}]
    return {"state": "structured", "scope": scope, "review_status": "unreviewed",
            "basis": "systemd.exec(5); review pending.", "target_inputs": ti,
            "checks": [check], "aggregation": "all", "limitations": ["Unit-config scope only."]}


class ReadinessTests(unittest.TestCase):
    def test_valid_systemd_property_needs_context_not_unsupported(self):
        state, reason = sv.readiness(spec())
        self.assertEqual(state, "needs_context")  # per-service: awaits a target, but recognized
        self.assertNotIn("does not support", reason)

    def test_non_whitelisted_property_is_needs_review(self):
        self.assertEqual(sv.readiness(spec(prop="SystemCallFilter"))[0], "needs_review")

    def test_wrong_scope_is_needs_review(self):
        self.assertEqual(sv.readiness(spec(scope="visible_kernel"))[0], "needs_review")

    def test_target_input_must_be_declared(self):
        self.assertEqual(sv.readiness(spec(target="other"))[0], "needs_review")

    def test_overlapping_predicates_rejected(self):
        self.assertEqual(sv.readiness(spec(enabled=("strict",), disabled=("strict",)))[0], "needs_review")

    def test_host_global_sysctl_still_ready(self):
        s = {"state": "structured", "scope": "visible_kernel", "review_status": "unreviewed",
             "basis": "b", "target_inputs": [], "aggregation": "all", "limitations": ["x"],
             "checks": [{"id": "k", "probe": {"type": "linux_sysctl", "key": "kernel.randomize_va_space"},
                         "enabled": {"values": ["2"]}, "otherwise": "unknown"}]}
        self.assertEqual(sv.readiness(s)[0], "ready")


class EvaluateTests(unittest.TestCase):
    def _run(self, mapping, env=LINUX, s=None):
        with mock.patch.object(sv, "read_systemd_property", side_effect=lambda unit, prop: (mapping.get(prop), None)):
            return sv.evaluate(s or spec(), env, "now")

    def test_enabled_when_value_matches(self):
        self.assertEqual(self._run({"ProtectSystem": "strict"})["state"], "enabled")

    def test_disabled_when_value_matches(self):
        self.assertEqual(self._run({"ProtectSystem": "no"})["state"], "disabled")

    def test_unrecognized_value_is_unknown_not_disabled(self):
        self.assertEqual(self._run({"ProtectSystem": "surprise"})["state"], "unknown")

    def test_missing_target_is_unknown_not_disabled(self):
        self.assertEqual(self._run({"ProtectSystem": "strict"}, env={"system": "linux"})["state"], "unknown")

    def test_non_linux_platform_is_unknown(self):
        self.assertEqual(self._run({"ProtectSystem": "strict"}, env={"system": "darwin"})["state"], "unknown")

    def test_read_error_is_unknown(self):
        with mock.patch.object(sv, "read_systemd_property", side_effect=lambda unit, prop: (None, "boom")):
            self.assertEqual(sv.evaluate(spec(), LINUX, "now")["state"], "unknown")

    def test_multi_check_mixed_is_partial(self):
        e = json.loads((ROOT / "data/entries/CME-709.json").read_text())
        ver = next(v for v in e["known_mitigations"] if v["id"] == "systemd-sandbox-drop-in")["verification"]
        good = {"ProtectSystem": "strict", "PrivateTmp": "yes", "PrivateDevices": "no", "ProtectHome": "yes"}
        with mock.patch.object(sv, "read_systemd_property", side_effect=lambda unit, prop: (good[prop], None)):
            self.assertEqual(sv.evaluate(ver, LINUX, "now")["state"], "partial")

    def _entry_check(self, cid, vid, mapping, env=LINUX):
        e = json.loads((ROOT / f"data/entries/{cid}.json").read_text())
        ver = next(v for v in e["known_mitigations"] if v["id"] == vid)["verification"]
        with mock.patch.object(sv, "read_systemd_property", side_effect=lambda unit, prop: (mapping.get(prop), None)):
            return sv.evaluate(ver, env, "now")["state"], sv.readiness(ver)[0]

    def test_memorymax_positive_only(self):
        # finite byte cap -> enabled; "infinity"/non-numeric -> unknown (integer_gt is undecidable there)
        self.assertEqual(self._entry_check("CME-704", "systemd-slice-limits", {"MemoryMax": "536870912"})[0], "enabled")
        self.assertEqual(self._entry_check("CME-704", "systemd-slice-limits", {"MemoryMax": "infinity"})[0], "unknown")
        self.assertEqual(self._entry_check("CME-704", "systemd-slice-limits", {"MemoryMax": "0"})[0], "unknown")

    def test_restart_enum_and_watchdog_numeric_multi_check(self):
        self.assertEqual(self._entry_check("CME-1204", "systemd-drop-in",
                         {"Restart": "on-failure", "WatchdogUSec": "30000000"})[0], "enabled")
        self.assertEqual(self._entry_check("CME-1204", "systemd-drop-in",
                         {"Restart": "on-failure", "WatchdogUSec": "0"})[0], "partial")
        self.assertEqual(self._entry_check("CME-1204", "systemd-drop-in",
                         {"Restart": "no", "WatchdogUSec": "0"})[0], "disabled")
        self.assertEqual(self._entry_check("CME-1204", "systemd-drop-in",
                         {"Restart": "on-success", "WatchdogUSec": "0"})[0], "unknown")

    def test_environment_contains_predicate(self):
        state, ready = self._entry_check("CME-117", "systemd-malloc-perturb", {"Environment": "LANG=C MALLOC_PERTURB_=165"})
        self.assertEqual((state, ready), ("enabled", "needs_context"))
        # absence is unknown, never disabled (positive-only check)
        self.assertEqual(self._entry_check("CME-117", "systemd-malloc-perturb", {"Environment": "LANG=C"})[0], "unknown")

    def test_contains_predicate_readiness(self):
        s = spec()
        s["checks"][0] = {"id": "c1", "probe": {"type": "systemd_property", "property": "Environment", "target_input": "service"},
                          "enabled": {"contains": "MALLOC_PERTURB_"}, "otherwise": "unknown"}
        self.assertEqual(sv.readiness(s)[0], "needs_context")
        s["checks"][0]["enabled"] = {"contains": ""}  # empty needle invalid
        self.assertEqual(sv.readiness(s)[0], "needs_review")

    def test_authored_entries_are_recognized_structured(self):
        for cid in ("CME-501", "CME-707", "CME-709", "CME-710", "CME-704", "CME-1204", "CME-117"):
            e = json.loads((ROOT / f"data/entries/{cid}.json").read_text())
            for v in e["known_mitigations"]:
                ver = v.get("verification") or {}
                if any(c["probe"].get("type") == "systemd_property" for c in ver.get("checks", [])):
                    self.assertEqual(sv.readiness(ver)[0], "needs_context", cid)


if __name__ == "__main__":
    unittest.main()
