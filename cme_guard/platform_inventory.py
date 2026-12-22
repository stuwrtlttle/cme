"""Build an environment-filtered inventory from a synchronized CME snapshot.

Filtering is based on verification/recipe platform metadata. No checks,
preconditions or remediation commands are executed.
"""
from __future__ import annotations

import platform
from typing import Any

from . import core


def detect_environment() -> dict[str, Any]:
    system = platform.system().lower()
    if system == "linux":
        info = core.os_release()
        distro = info.get("ID", "unknown").lower()
        like = info.get("ID_LIKE", "").lower().split()
        verification_tags = ["linux"]
        if distro == "rhel" or "rhel" in like:
            verification_tags.append("rhel")
        if distro == "debian" or "debian" in like:
            verification_tags.append("debian")
        return {"system": "linux", "distribution": distro, "version": info.get("VERSION_ID", "unknown"),
                "verification_platforms": verification_tags, "architecture": platform.machine()}
    if system == "darwin":
        return {"system": "macos", "distribution": "macos", "version": platform.mac_ver()[0] or "unknown",
                "verification_platforms": ["macos"], "architecture": platform.machine()}
    if system == "windows":
        return {"system": "windows", "distribution": "windows", "version": platform.release(),
                "verification_platforms": ["windows"], "architecture": platform.machine()}
    raise core.GuardError(f"Unsupported operating system for platform inventory: {system or 'unknown'}")


def _recipe(recipe: dict[str, Any]) -> dict[str, Any]:
    # Deliberately show only forward remediation steps; do not execute any commands.
    steps = recipe.get("steps", [])
    if not isinstance(steps, list):
        steps = []
    return {"id": recipe.get("id", "unknown"), "name": recipe.get("name", "Unnamed remediation"),
            "platform": recipe.get("platform"), "precondition": recipe.get("precondition"),
            "precondition_status": "not_checked", "legacy_verification": recipe.get("verify"),
            "verification": recipe.get("verification"),
            "steps": [{key: step[key] for key in ("description", "command", "idempotent", "requires_restart", "reversible") if key in step}
                      for step in steps if isinstance(step, dict)]}


def generate(snapshot: dict[str, Any], environment: dict[str, Any]) -> dict[str, Any]:
    tags = set(environment["verification_platforms"])
    # An explicit verification platform is required: generic 'any' does not establish an OS match.
    remediation_tags = tags | {"any"}
    controls = []
    for entry in snapshot["entries"]:
        checks = entry.get("verification", {}).get("commands", [])
        matched = [check for check in checks if isinstance(check, dict)
                   and isinstance(check.get("command"), str) and check["command"].strip()
                   and check.get("platform") in tags]
        if not matched:
            continue
        recipes = [_recipe(r) for r in entry.get("known_mitigations", entry.get("remediation", [])) if isinstance(r, dict)
                   and r.get("platform") in remediation_tags]
        # A recipe without any step command is not a usable remediation listing.
        recipes = [recipe for recipe in recipes if any(
            isinstance(step.get("command"), str) and step["command"].strip()
            for step in recipe["steps"])]
        controls.append({"cme_id": entry["cme_id"], "name": entry["control_name"],
                         "description": entry.get("description", ""),
                         "evidence_state": entry.get("evidence_state", "unknown"),
                         "status": "not_checked", "platform_match": "verification metadata only",
                         "verification": [{k: check[k] for k in ("command", "platform", "expected") if k in check}
                                          for check in matched],
                         "known_mitigations": recipes})
    return {"environment": environment, "source": snapshot.get("source"), "synced_at": snapshot.get("synced_at"),
            "content_sha256": snapshot.get("content_sha256"),
            "coverage": {"taxonomy_entries": len(snapshot["entries"]), "platform_matched": len(controls),
                         "with_known_mitigations": sum(bool(item["known_mitigations"]) for item in controls),
                         "without_known_mitigations": sum(not item["known_mitigations"] for item in controls),
                         "shown": len(controls)},
            "notice": "Platform matches are candidates, not proof the control applies or is enabled. Verification commands, recipe preconditions and changes were not run. Taxonomy commands are unreviewed and may contain placeholders, destructive operations, or reboots.",
            "controls": controls}
