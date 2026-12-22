"""Compile a platform-specific rule set from taxonomy data without mirroring it."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Any

from . import core, platform_inventory, structured_verification, taxonomy_sync


def default_rules_path() -> Path:
    return taxonomy_sync.default_snapshot().with_name("rules.json")


def compile_rules(source: str, environment: dict[str, Any]) -> dict[str, Any]:
    if source.startswith("https://"):
        entries = taxonomy_sync.fetch_remote(source)
        source_info = {"kind": "https", "location": source.rstrip("/")}
    elif "://" in source:
        raise core.GuardError("Only HTTPS taxonomy sources are supported")
    else:
        entries, location = taxonomy_sync.load_local(source)
        source_info = {"kind": "directory", "location": location}
    ids = [entry["cme_id"] for entry in entries]
    if not entries or len(ids) != len(set(ids)):
        raise core.GuardError("Taxonomy source is empty or contains duplicate CME IDs")
    entries.sort(key=lambda entry: int(entry["cme_id"].split("-")[1]))
    canonical = json.dumps(entries, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()
    stamp = datetime.now(timezone.utc).isoformat()
    transient = {"entries": entries, "source": source_info, "synced_at": stamp,
                 "content_sha256": hashlib.sha256(canonical).hexdigest()}
    report = platform_inventory.generate(transient, environment)
    source_by_id = {entry["cme_id"]: entry for entry in entries}
    generation = {"ready": 0, "needs_review": 0, "needs_context": 0}
    for control in report["controls"]:
        source_entry = source_by_id[control["cme_id"]]
        entry_digest = hashlib.sha256(json.dumps(source_entry, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()
        # Preserve only weakness links needed for CVE discovery, not full taxonomy entries.
        # These relationships produce leads, never CVE-specific proof or scoring credit.
        relationships = source_entry.get("relationships", [])
        control["weakness_links"] = [
            {key: link.get(key) for key in ("target_id", "method", "evidence_state")}
            for link in relationships if isinstance(link, dict)
            and link.get("target_namespace") == "CWE" and link.get("relationship_type") == "mitigates"
            and isinstance(link.get("target_id"), str)
        ] if isinstance(relationships, list) else []
        # The compiled artifact contains the matched control and mitigations, not the full entry.
        control.pop("verification", None)
        for mitigation in control["known_mitigations"]:
            spec = mitigation.pop("verification", None)
            state, reason = structured_verification.readiness(spec)
            generation[state] += 1
            mitigation["rule"] = {
                "id": f"{control['cme_id']}/{mitigation['id']}",
                "source": {"cme_id": control["cme_id"], "mitigation_id": mitigation["id"],
                           "entry_sha256": entry_digest},
                "generation": {"state": state, "reason": reason},
                "verification": spec,
            }
    report.update({"artifact_type": "cme_guard_rules", "schema_version": 1, "generated_at": stamp,
                   "generation": generation})
    return report


def _digest(document: dict[str, Any]) -> str:
    payload = {key: value for key, value in document.items() if key != "artifact_sha256"}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def save_rules(document: dict[str, Any], path: Path) -> None:
    document["artifact_sha256"] = _digest(document)
    path = path.expanduser()
    temp = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, prefix=".cme-rules-", delete=False) as out:
            temp = out.name
            json.dump(document, out, ensure_ascii=True, indent=2)
            out.write("\n")
        os.replace(temp, path)
        temp = None
    except OSError as exc:
        raise core.GuardError(f"Cannot write rules {path}: {exc}") from exc
    finally:
        if temp:
            try: os.unlink(temp)
            except OSError: pass


def load_rules(path: Path, environment: dict[str, Any]) -> dict[str, Any]:
    path = path.expanduser()
    try:
        with path.open(encoding="utf-8") as stream:
            doc = json.load(stream)
    except FileNotFoundError as exc:
        raise core.GuardError(f"No generated rules at {path}; run 'cme-guard sync' first") from exc
    except (OSError, ValueError, UnicodeError) as exc:
        raise core.GuardError(f"Cannot read rules {path}: {exc}") from exc
    if (not isinstance(doc, dict) or doc.get("artifact_type") != "cme_guard_rules" or doc.get("schema_version") != 1
            or not isinstance(doc.get("controls"), list) or not isinstance(doc.get("environment"), dict)
            or not isinstance(doc.get("generation"), dict) or not isinstance(doc.get("coverage"), dict)
            or not isinstance(doc.get("source"), dict) or not doc.get("synced_at")):
        raise core.GuardError("Invalid Guard rules artifact; run sync again")
    if doc.get("artifact_sha256") != _digest(doc):
        raise core.GuardError("Guard rules changed since generation; run sync again")
    for key in ("system", "distribution", "version", "verification_platforms", "architecture"):
        if doc["environment"].get(key) != environment.get(key):
            raise core.GuardError(f"Environment {key} changed since sync; regenerate rules on this system")
    return doc
