"""Fedora package/advisory leads and generated-rule CVE discovery.

DNF's installed-package advisory filters are not an exhaustive vulnerability
scanner. An advisory's CVE reference is not by itself proof of affectedness,
particularly when it appears in prose. We do not run repository commands or
mitigation commands from metadata.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import re
import subprocess
from typing import Any

from . import core, discovery, structured_verification

CVE = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,}\b", re.IGNORECASE | re.ASCII)
MAX_OUTPUT = 50 * 1024 * 1024
SCOPE = ("Fedora RPM packages and enabled DNF repositories only. This is an advisory-lead scan, "
         "not an exhaustive CVE or no-fix inventory; unreferenced CVEs, unavailable repositories, "
         "other software and runtime exposure are not assessed.")


def _run(argv: list[str]) -> str:
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=180, check=False)
    except (OSError, subprocess.TimeoutExpired, UnicodeError) as exc:
        raise core.GuardError(f"Cannot read system package/advisory data: {exc}") from exc
    if result.returncode:
        message = " ".join(result.stderr.split())[:500]
        raise core.GuardError(f"Package/advisory command failed ({argv[0]}): {message or result.returncode}")
    if len(result.stdout) > MAX_OUTPUT:
        raise core.GuardError("Package/advisory response exceeded the size limit")
    return result.stdout


def _json_list(raw: str, label: str) -> list:
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise core.GuardError(f"Invalid {label} JSON") from exc
    if not isinstance(value, list):
        raise core.GuardError(f"Invalid {label}: expected an array")
    return value


def package_inventory(raw: str) -> list[dict[str, str]]:
    items = []
    for line in raw.splitlines():
        fields = line.split("\t")
        if len(fields) != 5 or not all(fields):
            raise core.GuardError("Invalid RPM package inventory output")
        items.append(dict(zip(("name", "epoch", "version", "release", "arch"), fields)))
    if not items:
        raise core.GuardError("RPM returned an empty package inventory")
    return items


def _nevra(value: Any) -> tuple[str, str] | None:
    if not isinstance(value, str):
        return None
    try:
        before_arch, arch = value.rsplit(".", 1)
        name, version, release = before_arch.rsplit("-", 2)
    except ValueError:
        return None
    if not all((name, version, release, arch)):
        return None
    return name, arch


def build_report(environment: dict, packages: list[dict], listing: list, details: list,
                 source: str = "DNF5 enabled repositories") -> dict[str, Any]:
    installed: dict[tuple[str, str], list[dict]] = {}
    for package in packages:
        installed.setdefault((package["name"], package["arch"]), []).append(package)
    advisory_packages: dict[str, list[str]] = {}
    for entry in listing:
        if not isinstance(entry, dict) or entry.get("type", "").lower() != "security":
            continue
        name, nevra = entry.get("name"), entry.get("nevra")
        parsed = _nevra(nevra)
        if isinstance(name, str) and parsed in installed:
            advisory_packages.setdefault(name, []).append(nevra)
    by_cve: dict[str, dict] = {}
    without_cve = 0
    seen_advisories: set[str] = set()
    for entry in details:
        if not isinstance(entry, dict):
            continue
        name = entry.get("Name")
        if name not in advisory_packages or name in seen_advisories:
            continue
        seen_advisories.add(name)
        references = entry.get("references") or []
        structured: set[str] = set()
        text_leads: set[str] = set()
        if isinstance(references, list):
            for ref in references:
                if not isinstance(ref, dict):
                    continue
                if str(ref.get("Type", "")).lower() == "cve" and isinstance(ref.get("Id"), str):
                    if CVE.fullmatch(ref["Id"]):
                        structured.add(ref["Id"].upper())
                for field in ("Title",):
                    if isinstance(ref.get(field), str):
                        text_leads.update(x.upper() for x in CVE.findall(ref[field]))
        description = entry.get("Description")
        if isinstance(description, str):
            text_leads.update(x.upper() for x in CVE.findall(description))
        ids = structured | text_leads
        if not ids:
            without_cve += 1
        for cve in ids:
            row = by_cve.setdefault(cve, {"cve": cve, "advisories": [], "confidence": "text_lead",
                                         "applicability": "unknown", "fix_status": "unknown",
                                         "mitigations": [], "risk": "unknown"})
            if cve in structured:
                row["confidence"] = "structured_reference"
            updates = sorted(set(advisory_packages[name]))
            matched_installed = [p for update in updates for p in installed.get(_nevra(update), [])]
            row["advisories"].append({"id": name, "severity": str(entry.get("Severity", "unknown")),
                                       "reference": "structured CVE reference" if cve in structured else "advisory text or reference title",
                                       "installed_packages": matched_installed, "update_packages": updates})
    missing = sorted(set(advisory_packages) - seen_advisories)
    return {"generated_at": datetime.now(timezone.utc).isoformat(), "environment": environment,
            "source": source, "scope": SCOPE, "package_count": len(packages), "packages": packages,
            "advisory_count": len(advisory_packages), "advisories_without_cve": without_cve,
            "advisories_missing_details": missing,
            "cves": [by_cve[c] for c in sorted(by_cve)],
            "notice": ("CVE references are leads only: an advisory may mention an unrelated CVE. "
                       "Installed-version applicability, CVE fix status and unpatched CVEs are not established.")}


def scan(environment: dict) -> dict[str, Any]:
    if environment.get("system") != "linux" or environment.get("distribution") != "fedora":
        raise core.GuardError("Live advisory scanning currently supports Fedora with DNF5 only; Red Hat VEX is not yet implemented")
    packages = package_inventory(_run(["/usr/bin/rpm", "-qa", "--qf", "%{NAME}\\t%{EPOCHNUM}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\n"]))
    # Two views: list identifies installed-package update candidates, info supplies references.
    # --refresh requests fresh metadata; unavailable repositories must fail visibly.
    base = ["/usr/bin/dnf5", "--refresh", "--quiet", "--setopt=*.skip_if_unavailable=0", "advisory"]
    listing = _json_list(_run(base + ["list", "--updates", "--security", "--json"]), "DNF advisory list")
    details = _json_list(_run(base + ["info", "--updates", "--security", "--json"]), "DNF advisory info")
    return build_report(environment, packages, listing, details)


def mitigation_leads(cve: str, document: dict, environment: dict, record: dict) -> list[dict]:
    """Use compiled weakness links to discover leads, without implying efficacy."""
    record = discovery.validate_record(record, cve)
    if document.get("controls") and not all("weakness_links" in control for control in document["controls"]):
        raise core.GuardError("Rules predate CVE discovery metadata; sync again before finding mitigation leads")
    weaknesses = {item["cwe_id"] for item in discovery.weaknesses(record)}
    result = []
    for control in document.get("controls", []):
        matched = [link for link in control.get("weakness_links", []) if link.get("target_id") in weaknesses]
        if not matched:
            continue
        for item in control.get("known_mitigations", []):
            status = structured_verification.evaluate((item.get("rule") or {}).get("verification"), environment)
            result.append({"cme_id": control["cme_id"], "control": control["name"],
                           "mitigation_id": item["id"], "mitigation": item["name"],
                           "weaknesses": matched, "status": status, "applicability": "unknown",
                           "effect": "unknown; weakness association alone does not establish CVE-specific protection",
                           "steps": item.get("steps", [])})
    return result


def cvss_metrics(record: dict) -> list[dict]:
    """Preserve published base metrics as severity context, never an effective risk score."""
    containers = record.get("containers", {})
    cna, adp = containers.get("cna"), containers.get("adp", [])
    providers = ([cna] if isinstance(cna, dict) else []) + ([p for p in adp if isinstance(p, dict)] if isinstance(adp, list) else [])
    result = []
    for provider in providers:
        meta = provider.get("providerMetadata") or {}
        source = meta.get("shortName", "unknown") if isinstance(meta, dict) else "unknown"
        metrics = provider.get("metrics", [])
        if not isinstance(metrics, list):
            continue
        for group in metrics:
            if not isinstance(group, dict):
                continue
            for key in ("cvssV3_0", "cvssV3_1", "cvssV4_0"):
                item = group.get(key)
                if not isinstance(item, dict):
                    continue
                score, vector = item.get("baseScore"), item.get("vectorString")
                if type(score) not in (int, float) or not 0 <= score <= 10 or not isinstance(vector, str) or not vector.startswith("CVSS:"):
                    continue
                result.append({"version": item.get("version", key), "base_score": score,
                               "base_vector": vector, "provider": str(source)})
    return result


def fetch_assessment(cve: str, document: dict, environment: dict, path=None) -> dict:
    record, source = discovery.get_record(cve, path)
    return {"cve": cve, "record_source": source, "base_cvss": cvss_metrics(record),
            "mitigation_leads": mitigation_leads(cve, document, environment, record),
            "current_risk": "unknown", "projected_risk": "unknown",
            "notice": "Base CVSS is published severity, not current or projected risk; weakness-based leads do not establish CVE-specific mitigation."}


def render(report: dict) -> str:
    env = report["environment"]
    lines = [f"Fedora advisory leads: {env.get('distribution')} {env.get('version')} | scanned: {report['generated_at']}",
             f"Installed RPMs: {report['package_count']} | Security advisories with updates: {report['advisory_count']} | "
             f"Distinct CVE leads: {len(report['cves'])}",
             f"Security advisories without a CVE reference: {report['advisories_without_cve']} | "
             f"Advisories missing details: {len(report.get('advisories_missing_details', []))}",
             report["notice"], report["scope"], ""]
    if not report["cves"]:
        lines.append("No CVE leads in the available update advisories; this does not mean the system has no affected CVEs.")
    for row in report["cves"]:
        advisories = ", ".join(a["id"] for a in row["advisories"])
        advisories = "".join(ch if ch.isprintable() else " " for ch in advisories)
        lines.append(f"{row['cve']}  [{row['confidence']}]  {advisories}  applicability/fix: UNKNOWN")
    return "\n".join(lines)
