"""Curated CME adapter and read-only systemd inspection for the Guard PoC.

Taxonomy remediation strings are NEVER executed. Only explicitly implemented
handlers may inspect a system; the catalog selects and contextualizes a handler.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CATALOG = Path(__file__).with_name("catalog.json")
UNIT_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:@-]*\.service\Z", re.ASCII)
PROPERTIES = ("Id", "LoadState", "ActiveState", "MainPID", "FragmentPath",
              "DropInPaths", "ProtectSystem", "ReadWritePaths", "NoNewPrivileges")


class GuardError(Exception):
    """A report cannot be safely created from the supplied inputs."""


def read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError) as exc:
        raise GuardError(f"Cannot read {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise GuardError(f"Expected a JSON object in {path}")
    return data


def load_candidate(root: Path = ROOT, catalog: Path = CATALOG) -> tuple[dict[str, Any], dict[str, Any]]:
    """Bind our single curated adapter to exactly the taxonomy it was reviewed against."""
    manifest = read_json(catalog)
    candidates = manifest.get("candidates")
    if manifest.get("schema_version") != 1 or not isinstance(candidates, list) or len(candidates) != 1:
        raise GuardError("Unsupported catalog schema or candidate count")
    item = candidates[0]
    if not isinstance(item, dict):
        raise GuardError("Malformed catalog candidate")
    # Fixed identity and path: a data file cannot select arbitrary code or files.
    if any(item.get(k) != v for k, v in {
        "id": "systemd-protect-system", "cme_id": "CME-501",
        "source_file": "data/entries/CME-501.json", "remediation_id": "systemd-protect-system",
        "handler": "systemd_protect_system",
    }.items()):
        raise GuardError("Catalog binding is not supported by this proof of concept")
    for key in ("source_sha256", "review_status", "intent"):
        if not isinstance(item.get(key), str) or not item[key]:
            raise GuardError(f"Catalog field {key} must be a non-empty string")
    if not re.fullmatch(r"[0-9a-f]{64}", item["source_sha256"]):
        raise GuardError("Catalog source digest must be a SHA-256 hex digest")
    for key in ("limitations", "operator_checks"):
        if not isinstance(item.get(key), list) or not item[key] or not all(isinstance(x, str) and x for x in item[key]):
            raise GuardError(f"Catalog field {key} must be a non-empty list of strings")
    source = root / item["source_file"]
    try:
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
    except OSError as exc:
        raise GuardError(f"Cannot read taxonomy entry {source}: {exc}") from exc
    if digest != item.get("source_sha256"):
        raise GuardError("CME-501 changed since the catalog was authored; review the mapping before updating its pinned digest")
    entry = read_json(source)
    remediations = entry.get("known_mitigations", entry.get("remediation", []))
    if (entry.get("cme_id") != item["cme_id"] or not isinstance(remediations, list)
            or not any(isinstance(r, dict) and r.get("id") == item["remediation_id"] for r in remediations)):
        raise GuardError("The taxonomy entry no longer contains the curated implementation")
    return item, entry


def validate_unit(unit: str) -> None:
    if len(unit) > 255 or not UNIT_RE.fullmatch(unit) or unit.endswith("@.service"):
        raise GuardError("Provide a concrete, simple systemd service name, e.g. example.service")


def os_release() -> dict[str, str]:
    try:
        return platform.freedesktop_os_release()
    except (OSError, AttributeError):
        return {}


def inspect_live(unit: str) -> dict[str, Any]:
    validate_unit(unit)
    release = os_release()
    observed: dict[str, Any] = {
        "source": "live", "os_id": release.get("ID", "unknown"),
        "os_version": release.get("VERSION_ID", "unknown"), "systemctl": {}, "error": None,
    }
    if observed["os_id"] != "fedora":
        observed["error"] = "Live inspection is limited to Fedora for this proof of concept."
        return observed
    args = ["systemctl", "show", "--no-pager", "--plain"]
    args += [f"--property={name}" for name in PROPERTIES]
    args += ["--", unit]
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=10, check=False,
                                env={**os.environ, "LC_ALL": "C", "SYSTEMD_COLORS": "0"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        observed["error"] = f"systemctl unavailable: {exc}"
        return observed
    if result.returncode != 0:
        observed["error"] = f"systemctl could not inspect the service: {result.stderr.strip() or 'unknown error'}"
        return observed
    for line in result.stdout.splitlines():
        key, sep, value = line.partition("=")
        if sep and key in PROPERTIES:
            observed["systemctl"][key] = value
    return observed


def inspect_fixture(unit: str, path: Path) -> dict[str, Any]:
    validate_unit(unit)
    fixture = read_json(path)
    props = fixture.get("systemctl")
    if (not isinstance(props, dict) or any(not isinstance(k, str) or not isinstance(v, str)
                                          for k, v in props.items())
            or props.get("Id") != unit):
        raise GuardError("Fixture must contain string-valued systemctl properties for the requested service")
    if not isinstance(fixture.get("os_id"), str) or not isinstance(fixture.get("os_version"), str):
        raise GuardError("Fixture must contain string os_id and os_version")
    return {"source": "fixture (simulated, not live)", "os_id": fixture["os_id"],
            "os_version": fixture["os_version"], "systemctl": {k: v for k, v in props.items() if k in PROPERTIES},
            "error": None}


def build_report(unit: str, item: dict[str, Any], entry: dict[str, Any],
                 observation: dict[str, Any]) -> dict[str, Any]:
    validate_unit(unit)
    props = observation["systemctl"]
    # An absent/unloaded unit or unknown property can never become a positive result.
    if (observation["error"] or observation["os_id"] != "fedora"
            or props.get("LoadState") != "loaded" or not props.get("Id")):
        state = "unknown"
    elif props.get("ProtectSystem") == "strict":
        state = "already_configured"
    elif props.get("ProtectSystem") in ("no", "yes", "full"):
        state = "candidate_to_test"
    else:
        state = "unknown"
    return {
        "report_generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": {"service": unit, "observation_source": observation["source"],
                  "platform": {"id": observation["os_id"], "version": observation["os_version"]}},
        "control": {"cme_id": entry["cme_id"], "name": entry.get("control_name", ""),
                    "evidence_state": entry.get("evidence_state", "unknown"),
                    "source_file": item["source_file"], "source_sha256": item["source_sha256"],
                    "implementation_id": item["remediation_id"], "review_status": item["review_status"]},
        "observation": {"unit_properties": props, "error": observation["error"],
                        "runtime_effect": "unknown", "configuration_owner": "unknown"},
        "candidate": {"state": state, "intent": item["intent"],
                      "fragment": "[Service]\nProtectSystem=strict\n" if state == "candidate_to_test" else None,
                      "limitations": item["limitations"], "operator_checks": item["operator_checks"]},
        "notice": "Read-only proof of concept: no changes, approvals, application tests, or CVE risk claims.",
    }
