"""Read-only Fedora control inventory and explicitly conditional CVE assessment.

This module NEVER runs taxonomy commands or modifies system configuration.
Each observed control has a bounded, purpose-built implementation below.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
from typing import Any

from . import core

CATALOG = Path(__file__).with_name("inventory_catalog.json")
CME_RE = re.compile(r"CME-[0-9]{3,4}\Z")
CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}\Z")
SUPPORTED = {
    "CME-101": ("kernel_aslr", "sysctl-full-aslr", "visible_kernel"),
    "CME-108": ("kernel_kptr", "sysctl-kptr-restrict", "visible_kernel"),
    "CME-118": ("protected_links", "sysctl-protected-links", "visible_kernel"),
    "CME-301": ("selinux", "selinux-enforcing", "visible_kernel"),
    "CME-501": ("protect_system", "systemd-protect-system", "service"),
    "CME-707": ("no_new_privileges", "systemd-no-new-privileges", "service"),
}
SYSCTLS = {
    "kernel.randomize_va_space": "/proc/sys/kernel/randomize_va_space",
    "kernel.kptr_restrict": "/proc/sys/kernel/kptr_restrict",
    "fs.protected_symlinks": "/proc/sys/fs/protected_symlinks",
    "fs.protected_hardlinks": "/proc/sys/fs/protected_hardlinks",
    "fs.protected_regular": "/proc/sys/fs/protected_regular",
    "fs.protected_fifos": "/proc/sys/fs/protected_fifos",
    "selinux.enforce": "/sys/fs/selinux/enforce",
}


def load_catalog(path: Path = CATALOG) -> dict[str, dict[str, Any]]:
    document = core.read_json(path)
    rows = document.get("controls")
    if document.get("schema_version") != 1 or not isinstance(rows, list):
        raise core.GuardError("Unsupported inventory catalog schema")
    catalog: dict[str, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("cme_id") not in SUPPORTED:
            raise core.GuardError("Unsupported inventory catalog entry")
        cid = row["cme_id"]
        if cid in catalog or (row.get("handler"), row.get("remediation_id"), row.get("scope")) != SUPPORTED[cid]:
            raise core.GuardError(f"Invalid or duplicate curated binding for {cid}")
        for field in ("source_sha256", "potential_effect", "enable", "disable", "limitation"):
            if not isinstance(row.get(field), str) or not row[field]:
                raise core.GuardError(f"Missing catalog field {field} for {cid}")
        if not re.fullmatch(r"[0-9a-f]{64}", row["source_sha256"]):
            raise core.GuardError(f"Invalid taxonomy digest for {cid}")
        catalog[cid] = row
    if set(catalog) != set(SUPPORTED):
        raise core.GuardError("Inventory catalog does not contain all supported bindings")
    return catalog


def load_entries(root: Path = core.ROOT) -> dict[str, dict[str, Any]]:
    entries: dict[str, dict[str, Any]] = {}
    for path in sorted((root / "data/entries").glob("CME-*.json")):
        if not CME_RE.fullmatch(path.stem):
            continue
        entry = core.read_json(path)
        if entry.get("cme_id") != path.stem:
            raise core.GuardError(f"Taxonomy ID mismatch in {path}")
        entries[path.stem] = entry
    if not entries:
        raise core.GuardError("No CME taxonomy entries found")
    return entries


def entry_current(cid: str, item: dict[str, Any], entry: dict[str, Any], root: Path = core.ROOT) -> bool:
    try:
        digest = hashlib.sha256((root / "data/entries" / f"{cid}.json").read_bytes()).hexdigest()
    except OSError:
        return False
    remediations = entry.get("known_mitigations", entry.get("remediation", []))
    return (digest == item["source_sha256"] and isinstance(remediations, list)
            and any(isinstance(r, dict) and r.get("id") == item["remediation_id"] for r in remediations))


def _read_value(path: str) -> dict[str, str | None]:
    try:
        return {"value": Path(path).read_text(encoding="ascii").strip(), "error": None, "path": path}
    except (OSError, UnicodeError) as exc:
        return {"value": None, "error": f"{type(exc).__name__}: {exc}", "path": path}


def collect_live(service: str | None = None) -> dict[str, Any]:
    if service:
        core.validate_unit(service)
    release = core.os_release()
    os_id = release.get("ID", "unknown")
    in_container = Path("/run/.containerenv").exists() or Path("/.dockerenv").exists()
    observation: dict[str, Any] = {
        "source": "live", "os_id": os_id, "os_version": release.get("VERSION_ID", "unknown"),
        "container": "detected" if in_container else "not_detected", "values": {}, "service": None,
    }
    if os_id != "fedora":
        observation["error"] = "Live inspection is limited to Fedora for this proof of concept."
        return observation
    observation["error"] = None
    observation["values"] = {key: _read_value(path) for key, path in SYSCTLS.items()}
    if service:
        observation["service"] = core.inspect_live(service)
    return observation


def collect_fixture(path: Path, service: str | None = None) -> dict[str, Any]:
    if service:
        core.validate_unit(service)
    data = core.read_json(path)
    if (not isinstance(data.get("os_id"), str) or not isinstance(data.get("os_version"), str)
            or not isinstance(data.get("values"), dict) or data.get("container") not in ("detected", "not_detected", "unknown")):
        raise core.GuardError("Invalid inventory fixture: expected os_id, os_version, container and values")
    values = {}
    for key in SYSCTLS:
        value = data["values"].get(key)
        if value is not None and not isinstance(value, str):
            raise core.GuardError(f"Fixture value {key} must be a string or null")
        values[key] = {"value": value, "error": None if value is not None else "fixture value unavailable", "path": "fixture"}
    unit_observation = None
    if service:
        props = data.get("systemctl")
        if (not isinstance(props, dict) or props.get("Id") != service
                or any(not isinstance(k, str) or not isinstance(v, str) for k, v in props.items())):
            raise core.GuardError("Fixture systemctl properties must match the selected service")
        unit_observation = {"systemctl": {k: v for k, v in props.items() if k in core.PROPERTIES}, "error": None}
    return {"source": "fixture (simulated, not live)", "os_id": data["os_id"],
            "os_version": data["os_version"], "container": data["container"],
            "values": values, "service": unit_observation, "error": None}


def _interpret(handler: str, observed: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
    if observed.get("error"):
        return "unknown", observed["error"], {}
    if observed.get("os_id") != "fedora":
        return "unknown", "Only Fedora observations are supported by this proof of concept.", {}
    if handler in ("protect_system", "no_new_privileges"):
        service = observed.get("service")
        if not service:
            return "unknown", "Select a systemd service with --service to inspect this control.", {}
        props = service.get("systemctl", {})
        if service.get("error") or props.get("LoadState") != "loaded" or not props.get("Id"):
            return "unknown", service.get("error") or "Service is missing or not loaded.", props
        key = "ProtectSystem" if handler == "protect_system" else "NoNewPrivileges"
        value = props.get(key)
        if value == ("strict" if handler == "protect_system" else "yes"):
            return "configured", f"Loaded unit reports {key}={value}; runtime effect remains unknown.", props
        if value in (("no", "yes", "full") if handler == "protect_system" else ("no",)):
            state = "partial" if handler == "protect_system" and value in ("yes", "full") else "inactive"
            return state, f"Loaded unit reports {key}={value}; runtime effect remains unknown.", props
        return "unknown", f"Unrecognized or unavailable {key} property.", props
    keys = {"kernel_aslr": ["kernel.randomize_va_space"], "kernel_kptr": ["kernel.kptr_restrict"],
            "protected_links": ["fs.protected_symlinks", "fs.protected_hardlinks", "fs.protected_regular", "fs.protected_fifos"],
            "selinux": ["selinux.enforce"]}[handler]
    values = {key: observed["values"].get(key, {"value": None, "error": "not collected"}) for key in keys}
    raw = [values[key].get("value") for key in keys]
    if any(value is None for value in raw):
        reason = "One or more required kernel observations are unavailable."
        if handler == "selinux":
            reason += " Missing SELinux state is not proof it is disabled."
        return "unknown", reason, values
    if handler == "kernel_aslr":
        states = {"0": "inactive", "1": "partial", "2": "active"}
        state = states.get(raw[0], "unknown")
    elif handler == "kernel_kptr":
        states = {"0": "inactive", "1": "active", "2": "active"}
        state = states.get(raw[0], "unknown")
    elif handler == "selinux":
        state = {"0": "inactive", "1": "active"}.get(raw[0], "unknown")
    else:
        if any(value not in ("0", "1", "2") for value in raw) or any(value not in ("0", "1") for value in raw[:2]):
            state = "unknown"
        elif raw == ["1", "1", "2", "2"]:
            state = "active"
        elif raw == ["0", "0", "0", "0"]:
            state = "inactive"
        else:
            state = "partial"
    return state, "Observed values describe the visible kernel, not proof of CVE mitigation or all process behavior.", values


def evaluate_control(cid: str, entry: dict[str, Any], item: dict[str, Any] | None,
                     observed: dict[str, Any], root: Path = core.ROOT) -> dict[str, Any]:
    result: dict[str, Any] = {"cme_id": cid, "name": entry.get("control_name", ""),
                              "evidence_state": entry.get("evidence_state", "unknown"),
                              "scope": item["scope"] if item else "unassessed",
                              "status": "unknown", "reason": "No purpose-built inspector for this CME in the prototype.",
                              "evidence": {}, "remediation": None, "potential_effect": None}
    if not item:
        # Taxonomy text is discovery metadata only; it is not validated for this CVE or host.
        description = entry.get("description", "")
        if isinstance(description, str):
            result["unassessed_taxonomy_description"] = "".join(
                ch if ch.isprintable() else " " for ch in description)[:500]
        result["unassessed_taxonomy_remediations"] = [
            {"id": r.get("id"), "name": r.get("name"), "platform": r.get("platform")}
            for r in entry.get("known_mitigations", entry.get("remediation", [])) if isinstance(r, dict)]
        return result
    if not entry_current(cid, item, entry, root=root):
        result["reason"] = "Taxonomy entry changed since this binding was authored; review is required."
        return result
    state, reason, evidence = _interpret(item["handler"], observed)
    result.update(status=state, reason=reason, evidence=evidence,
                  potential_effect=item["potential_effect"], limitation=item["limitation"])
    availability = {"active": "configured", "configured": "configured", "inactive": "candidate_to_enable",
                    "partial": "candidate_to_tighten", "unknown": "undetermined"}[state]
    result["remediation"] = {"id": item["remediation_id"], "availability": availability,
                             "enable": item["enable"], "disable": item["disable"],
                             "execution": "informational only; Guard does not change settings",
                             "authorization_and_management": "Confirm scope, permissions, configuration owner, tests and recovery before any change."}
    return result


def make_inventory(observed: dict[str, Any], root: Path = core.ROOT,
                   catalog_path: Path = CATALOG) -> dict[str, Any]:
    catalog = load_catalog(catalog_path)
    entries = load_entries(root)
    rows = [evaluate_control(cid, entry, catalog.get(cid), observed, root=root)
            for cid, entry in sorted(entries.items(), key=lambda item: int(item[0].split("-")[1]))]
    supported_count = sum(1 for row in rows if row["cme_id"] in catalog)
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    return {"generated_at": datetime.now(timezone.utc).isoformat(),
            "environment": {k: observed.get(k) for k in ("source", "os_id", "os_version", "container")},
            "scope_warning": "Observations are from this execution environment and its visible kernel; container results do not inventory the host. An undetected container is not proof of a host.",
            "coverage": {"taxonomy_entries": len(rows), "implemented_inspectors": supported_count,
                         "unassessed_entries": len(rows) - supported_count, "status_counts": counts},
            "controls": rows}


def make_assessment(cve: str, cmes: list[str], inventory: dict[str, Any]) -> dict[str, Any]:
    cve = cve.upper()
    if not CVE_RE.fullmatch(cve):
        raise core.GuardError("CVE must use the format CVE-YYYY-NNNN (or more digits)")
    if not cmes:
        raise core.GuardError("Provide at least one --cme ID")
    index = {row["cme_id"]: row for row in inventory["controls"]}
    unique = list(dict.fromkeys(cid.upper() for cid in cmes))
    for cid in unique:
        if not CME_RE.fullmatch(cid) or cid not in index:
            raise core.GuardError(f"Unknown or invalid CME ID: {cid}")
    results = []
    for cid in unique:
        row = dict(index[cid])
        row["cve_relationship"] = "user-supplied candidate; not independently verified"
        row["vulnerability_applicability"] = "unknown"
        row["risk_impact"] = {"specific_to_cve": "unknown", "quantitative_reduction": None,
                              "reason": "No verified CVE-control effect, affected-product determination, and workload-specific effectiveness evidence are available.",
                              "conditional_mechanism": row.get("potential_effect")}
        results.append(row)
    return {"generated_at": inventory["generated_at"], "cve": cve,
            "environment": inventory["environment"], "scope_warning": inventory["scope_warning"],
            "notice": "The CVE/CME association is supplied by the user, not verified. Installed affected versions and vulnerability status are not checked. No risk scores or CVE-specific mitigation claims are calculated.",
            "controls": results}
