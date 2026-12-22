"""Discover candidate CME controls from published CVE records and curated links.

A CWE association is only a discovery lead, never proof of mitigation. CVE
records and taxonomy commands are data and are never executed.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from . import core, inventory

LINKS = Path(__file__).with_name("cve_links.json")
CWE_RE = re.compile(r"CWE-[0-9]+\Z")
MAX_RECORD_BYTES = 2 * 1024 * 1024


class RecordUnavailable(core.GuardError):
    """The authoritative record could not be retrieved over the network."""


def normalize_cve(cve: str) -> str:
    result = cve.upper()
    if not inventory.CVE_RE.fullmatch(result):
        raise core.GuardError("CVE must use the format CVE-YYYY-NNNN (or more digits)")
    return result


def fetch_record(cve: str) -> dict[str, Any]:
    cve = normalize_cve(cve)
    url = f"https://cveawg.mitre.org/api/cve/{cve}"
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "CME-Guard-PoC/0.1"})
    try:
        with urlopen(request, timeout=12) as response:
            raw = response.read(MAX_RECORD_BYTES + 1)
        if len(raw) > MAX_RECORD_BYTES:
            raise core.GuardError("CVE Services record exceeded the size limit")
        data = json.loads(raw)
    except HTTPError as exc:
        code = exc.code
        exc.close()
        if code in (400, 404, 410):
            raise core.GuardError(f"CVE Services rejected or could not find {cve}: HTTP {code}") from exc
        raise RecordUnavailable(f"Could not retrieve {cve} from CVE Services: HTTP {code}") from exc
    except (URLError, OSError, TimeoutError) as exc:
        raise RecordUnavailable(f"Could not retrieve {cve} from CVE Services: {exc}") from exc
    except ValueError as exc:
        raise core.GuardError(f"CVE Services returned an invalid JSON record for {cve}") from exc
    return validate_record(data, cve)


def validate_record(data: Any, cve: str) -> dict[str, Any]:
    cve = normalize_cve(cve)
    if not isinstance(data, dict) or data.get("dataType") != "CVE_RECORD":
        raise core.GuardError("CVE input is not a CVE_RECORD object")
    metadata = data.get("cveMetadata")
    if not isinstance(metadata, dict) or not isinstance(metadata.get("cveId"), str) or metadata["cveId"].upper() != cve:
        raise core.GuardError("CVE record does not match the requested CVE")
    if metadata.get("state") != "PUBLISHED":
        raise core.GuardError("CVE record is not published; do not infer controls from it")
    if not isinstance(data.get("containers"), dict):
        raise core.GuardError("CVE record has no containers object")
    return data


def get_record(cve: str, path: Path | None = None) -> tuple[dict[str, Any], str]:
    cve = normalize_cve(cve)
    if path is not None:
        return validate_record(core.read_json(path), cve), f"local CVE record: {path} (not independently verified)"
    return fetch_record(cve), f"CVE Services: https://cveawg.mitre.org/api/cve/{cve}"


def weaknesses(record: dict[str, Any]) -> list[dict[str, str]]:
    containers = record["containers"]
    cna = containers.get("cna")
    adp = containers.get("adp", [])
    providers = ([cna] if isinstance(cna, dict) else []) + ([p for p in adp if isinstance(p, dict)] if isinstance(adp, list) else [])
    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for provider in providers:
        meta = provider.get("providerMetadata", {})
        short = meta.get("shortName", "unknown provider") if isinstance(meta, dict) else "unknown provider"
        short = short if isinstance(short, str) else "unknown provider"
        # Sanitize untrusted provider names before they reach a terminal.
        short = "".join(ch if ch.isprintable() else " " for ch in short)[:120]
        problem_types = provider.get("problemTypes", [])
        if not isinstance(problem_types, list):
            continue
        for problem in problem_types:
            if not isinstance(problem, dict) or not isinstance(problem.get("descriptions", []), list):
                continue
            for desc in problem.get("descriptions", []):
                if not isinstance(desc, dict):
                    continue
                cwe = desc.get("cweId")
                if not isinstance(cwe, str) or not CWE_RE.fullmatch(cwe):
                    continue
                key = (cwe, short)
                if key not in seen:
                    found.append({"cwe_id": cwe, "provider": short})
                    seen.add(key)
    return found


def curated_links(cve: str, path: Path = LINKS) -> list[dict[str, str]]:
    doc = core.read_json(path)
    links = doc.get("links")
    if doc.get("schema_version") != 1 or not isinstance(links, list):
        raise core.GuardError("Unsupported CVE-to-CME link catalog")
    selected = []
    for link in links:
        if not isinstance(link, dict):
            raise core.GuardError("Invalid CVE-to-CME link")
        fields = ("cve_id", "cme_id", "type", "summary", "conditions", "source", "source_checked_at", "review_status")
        if any(not isinstance(link.get(field), str) or not link[field] for field in fields):
            raise core.GuardError("Incomplete CVE-to-CME link")
        if (not inventory.CVE_RE.fullmatch(link["cve_id"]) or not inventory.CME_RE.fullmatch(link["cme_id"])
                or link["type"] != "curated_vendor_advisory" or not link["source"].startswith("https://")):
            raise core.GuardError("Invalid CVE-to-CME link identifiers or source")
        if link["cve_id"] == cve:
            selected.append({field: link[field] for field in fields})
    return selected


def discover(cve: str, record: dict[str, Any] | None, record_source: str,
             inv: dict[str, Any], record_error: str | None = None) -> dict[str, Any]:
    cve = normalize_cve(cve)
    if record is not None:
        record = validate_record(record, cve)
    weak = weaknesses(record) if record is not None else []
    entries = inventory.load_entries()
    index = {row["cme_id"]: row for row in inv["controls"]}
    matches: dict[str, list[dict[str, Any]]] = {}
    for link in curated_links(cve):
        cid = link["cme_id"]
        if cid not in index:
            raise core.GuardError(f"Curated CVE mapping references unknown {cid}")
        matches.setdefault(cid, []).append({"type": link["type"], "source": link["source"],
                                           "summary": link["summary"], "conditions": link["conditions"],
                                           "source_checked_at": link["source_checked_at"], "review_status": link["review_status"]})
    for cid, entry in entries.items():
        relationships = entry.get("relationships", [])
        if not isinstance(relationships, list):
            continue
        for rel in relationships:
            if not isinstance(rel, dict) or rel.get("target_namespace") != "CWE" or rel.get("relationship_type") != "mitigates":
                continue
            for weakness in weak:
                if rel.get("target_id") == weakness["cwe_id"]:
                    matches.setdefault(cid, []).append({"type": "cwe_relationship", "cwe_id": weakness["cwe_id"],
                                                       "provider": weakness["provider"],
                                                       "relationship_evidence_state": rel.get("evidence_state", "unknown"),
                                                       "method": rel.get("method", "unknown")})
    # Vendor-specific link first, then implemented inspectors, then numeric CME ID.
    ordered = sorted(matches, key=lambda cid: (
        not any(match["type"] == "curated_vendor_advisory" for match in matches[cid]),
        index[cid]["scope"] == "unassessed", int(cid.split("-")[1])))
    controls = []
    for cid in ordered:
        row = dict(index[cid])
        row["discovery_matches"] = matches[cid]
        vendor = any(match["type"] == "curated_vendor_advisory" for match in matches[cid])
        row["cve_relationship"] = ("curated vendor-advisory lead; product and workload applicability unknown" if vendor
                                   else "weakness-based candidate; CVE-specific mitigation not established")
        row["vulnerability_applicability"] = "unknown"
        row["risk_impact"] = {"specific_to_cve": "unknown", "quantitative_reduction": None,
                              "reason": "No verified CVE-specific effect for this installed product and workload is available.",
                              "conditional_mechanism": row.get("potential_effect")}
        controls.append(row)
    metadata = record.get("cveMetadata", {}) if record else {}
    return {"generated_at": inv["generated_at"], "cve": cve, "environment": inv["environment"],
            "scope_warning": inv["scope_warning"],
            "notice": "Candidates are discovery leads, not confirmed mitigations. CWE links can be broad or irrelevant. Installed affected versions and workload-specific effectiveness are not checked; risk reduction is unknown.",
            "discovery": {"record_source": record_source, "record_error": record_error,
                          "record_updated_at": metadata.get("dateUpdated"), "weaknesses": weak,
                          "status": "incomplete" if record_error else ("candidates_found" if controls else "no_candidates_found"),
                          "candidate_count": len(controls)},
            "controls": controls}
