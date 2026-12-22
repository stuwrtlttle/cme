"""Taxonomy-derived status checks run safely and never interpret shell data."""
import json
from pathlib import Path
import subprocess
import unittest
from unittest import mock

from cme_guard import verification_engine as engine

ROOT = Path(__file__).resolve().parents[1]
ENV = {"system": "linux"}


def recipe(cid, rid):
    data = json.loads((ROOT / "data/entries" / f"{cid}.json").read_text())
    return data, next(r for r in data["known_mitigations"] if r["id"] == rid)


class TaxonomySysctlTests(unittest.TestCase):
    def setUp(self):
        # This is deliberately not a hard-coded CME binding.
        self.entry = {"cme_id": "CME-999", "verification": {"commands": []}}
        self.recipe = {"id": "example", "verify": "sysctl fs.protected_symlinks fs.protected_hardlinks",
                       "steps": [{"command": "sysctl -w fs.protected_symlinks=1 fs.protected_hardlinks=1"}]}

    @mock.patch("cme_guard.verification_engine._read")
    def test_new_taxonomy_recipe_can_be_verified_without_new_cme_binding(self, read):
        read.return_value = ("1", None)
        result = engine.check(self.entry, self.recipe, ENV, "now")
        self.assertEqual(result["state"], "enabled")
        self.assertEqual(result["method"], "taxonomy_sysctl")
        self.assertEqual(read.call_count, 2)
        self.assertEqual({x["expected"] for x in result["evidence"]}, {"1"})

    @mock.patch("cme_guard.verification_engine._read", return_value=("2", None))
    def test_mismatch_is_unknown_not_falsely_disabled(self, _read):
        result = engine.check(self.entry, self.recipe, ENV, "now")
        self.assertEqual(result["state"], "unknown")
        self.assertIn("alternate", result["reason"])

    @mock.patch("cme_guard.verification_engine._read", return_value=(None, "permission denied"))
    def test_unreadable_value_is_unknown(self, _read):
        result = engine.check(self.entry, self.recipe, ENV, "now")
        self.assertEqual(result["state"], "unknown")
        self.assertEqual(result["evidence"][0]["error"], "permission denied")

    @mock.patch("cme_guard.verification_engine._read", return_value=("1", None))
    def test_cat_chains_are_interpreted_without_shell(self, read):
        self.recipe["verify"] = "cat /proc/sys/fs/protected_symlinks && cat /proc/sys/fs/protected_hardlinks"
        self.assertEqual(engine.check(self.entry, self.recipe, ENV, "now")["state"], "enabled")
        self.assertEqual(read.call_count, 2)

    @mock.patch("cme_guard.verification_engine._read")
    @mock.patch("cme_guard.verification_engine.subprocess.run")
    def test_shell_injection_and_ambiguous_targets_never_execute(self, run, read):
        samples = [
            ("sysctl fs.protected_symlinks; touch /tmp/unsafe", "sysctl -w fs.protected_symlinks=1"),
            ("cat /proc/sys/fs/../../etc/passwd", "sysctl -w fs.protected_symlinks=1"),
            ("sysctl fs.protected_symlinks", "sysctl -w fs.protected_symlinks=1 && touch /tmp/unsafe"),
            ("sysctl fs.protected_symlinks", "sysctl -w fs.protected_hardlinks=1"),
            ("sysctl fs.protected_symlinks", "sysctl -w fs.protected_symlinks=$(touch /tmp/unsafe)"),
        ]
        for verification, command in samples:
            with self.subTest(verification=verification, command=command):
                self.recipe["verify"] = verification
                self.recipe["steps"] = [{"command": command}]
                self.assertEqual(engine.check(self.entry, self.recipe, ENV, "now")["state"], "unknown")
        read.assert_not_called()
        run.assert_not_called()


class TaxonomyMountTests(unittest.TestCase):
    def setUp(self):
        self.entry, self.recipe = recipe("CME-502", "mount-noexec")
        # Mount options are per mount in the sixth field; /tmp inherits root.
        self.mountinfo = ("1 0 0:1 / / rw,relatime - overlay overlay rw\n"
                          "2 1 0:2 / /dev/shm rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw\n")

    @mock.patch("cme_guard.verification_engine.Path.resolve")
    @mock.patch("cme_guard.verification_engine._read_mountinfo")
    def test_checks_all_recipe_flags_on_effective_mounts(self, read, resolve):
        resolve.side_effect = lambda strict: Path("/tmp") if resolve.call_count == 1 else Path("/dev/shm")
        read.return_value = self.mountinfo
        result = engine.check(self.entry, self.recipe, ENV, "now")
        self.assertEqual(result["state"], "partial")
        self.assertEqual(result["method"], "taxonomy_mount")
        self.assertEqual(result["evidence"][0]["mountpoint"], "/")
        self.assertEqual(result["evidence"][1]["mountpoint"], "/dev/shm")

    @mock.patch("cme_guard.verification_engine.Path.resolve", side_effect=FileNotFoundError("missing"))
    @mock.patch("cme_guard.verification_engine._read_mountinfo", return_value="1 0 0:1 / / rw - overlay overlay rw\n")
    def test_missing_targets_are_unknown_not_disabled(self, _read, _resolve):
        self.assertEqual(engine.check(self.entry, self.recipe, ENV, "now")["state"], "unknown")

    @mock.patch("cme_guard.verification_engine.Path.resolve", return_value=Path("/tmp"))
    @mock.patch("cme_guard.verification_engine._read_mountinfo")
    def test_stacked_mounts_are_unknown(self, read, _resolve):
        read.return_value = ("1 0 0:1 / / rw - overlay overlay rw\n"
                             "2 1 0:2 / /tmp rw,noexec - tmpfs tmpfs rw\n"
                             "3 1 0:3 / /tmp rw - tmpfs tmpfs rw\n")
        self.assertEqual(engine.check(self.entry, self.recipe, ENV, "now")["state"], "unknown")


class OtherSafeChecksTests(unittest.TestCase):
    @mock.patch("cme_guard.verification_engine._read", return_value=("none integrity [confidentiality]", None))
    def test_lockdown_uses_recipe_specific_target(self, _read):
        entry, integrity = recipe("CME-109", "grub-lockdown-integrity")
        _, confidentiality = recipe("CME-109", "grub-lockdown-confidentiality")
        self.assertEqual(engine.check(entry, integrity, ENV, "now")["state"], "enabled")
        self.assertEqual(engine.check(entry, confidentiality, ENV, "now")["state"], "enabled")
        with mock.patch("cme_guard.verification_engine._read", return_value=("none [integrity] confidentiality", None)):
            self.assertEqual(engine.check(entry, confidentiality, ENV, "now")["state"], "partial")
        with mock.patch("cme_guard.verification_engine._read", return_value=("[none] integrity confidentiality", None)):
            self.assertEqual(engine.check(entry, integrity, ENV, "now")["state"], "disabled")

    @mock.patch("cme_guard.verification_engine.Path.is_file", return_value=True)
    @mock.patch("cme_guard.verification_engine.subprocess.run")
    def test_secureboot_uses_fixed_argv_and_does_not_claim_mok_completion(self, run, _file):
        entry, item = recipe("CME-111", "uefi-secure-boot-mok")
        run.return_value = subprocess.CompletedProcess([], 0, "SecureBoot enabled\n", "")
        status = engine.check(entry, item, ENV, "now")
        self.assertEqual(status["state"], "partial")
        self.assertIn("MOK", status["reason"])
        self.assertEqual(run.call_args.args[0], ["/usr/bin/mokutil", "--sb-state"])
        self.assertNotIn("shell", run.call_args.kwargs)
        run.return_value = subprocess.CompletedProcess([], 0, "SecureBoot disabled\n", "")
        self.assertEqual(engine.check(entry, item, ENV, "now")["state"], "disabled")
        run.return_value = subprocess.CompletedProcess([], 1, "", "access denied")
        self.assertEqual(engine.check(entry, item, ENV, "now")["state"], "unknown")

    @mock.patch("cme_guard.verification_engine.subprocess.run")
    def test_placeholder_network_and_side_effect_verification_not_executed(self, run):
        examples = [
            ("CME-501", "systemd-protect-system", "service"),
            ("CME-705", "podman-cap-drop-all", "image"),
            ("CME-904", "modsecurity-apache-crs", "network request"),
        ]
        for cid, rid, reason in examples:
            with self.subTest(cid=cid):
                entry, item = recipe(cid, rid)
                result = engine.check(entry, item, ENV, "now")
                self.assertEqual(result["state"], "unknown")
                self.assertIn(reason, result["reason"])
        run.assert_not_called()
