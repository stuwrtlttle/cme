"""CLI entry point: python3 -m cme_guard."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .core import GuardError, build_report, inspect_fixture, inspect_live, load_candidate, validate_unit


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cme-guard", description="Read-only control inventory and CVE discovery proof of concept",
                                epilog="Shortcut: python3 -m cme_guard CVE-2024-21626")
    sub = p.add_subparsers(dest="command")
    sub.add_parser("catalog", help="Show the curated inventory control bindings")
    preview = sub.add_parser("inspect", help="Inspect one service and preview a candidate; never change it")
    preview.add_argument("service", help="Concrete service name, e.g. example.service")
    preview.add_argument("--fixture", type=Path, help="Use explicitly simulated observations from a JSON file")
    preview.add_argument("--json", action="store_true", help="Emit a structured report")
    sync = sub.add_parser("sync", help="Generate local environment-specific rules from the CME Taxonomy")
    sync.add_argument("--source", default="https://cmetaxonomy.org/api", help="HTTPS taxonomy API base or local entries directory")
    sync.add_argument("--state", type=Path, help="Generated rules file (default: XDG data directory)")
    tui = sub.add_parser("tui", help="Browse generated controls and known mitigations interactively")
    tui.add_argument("--source", default="https://cmetaxonomy.org/api", help="Taxonomy source used when syncing")
    tui.add_argument("--state", type=Path, help="Generated rules file (default: XDG data directory)")
    inv = sub.add_parser("inventory", help="Show platform-filtered controls and their known mitigation commands (default)")
    inv.add_argument("--state", type=Path, help="Generated rules file (default: XDG data directory)")
    inv.add_argument("--cme", help="Show details for one platform-matched control")
    inv.add_argument("--all", action="store_true", help="Include controls with no platform-matching known mitigation commands")
    inv.add_argument("--status", action="store_true", help="Read safe runtime evidence for supported known mitigation statuses")
    verbosity = inv.add_mutually_exclusive_group()
    verbosity.add_argument("--summary", action="store_true", help="Show the compact summary (default)")
    verbosity.add_argument("--details", action="store_true", help="Show verification and known mitigation commands")
    inv.add_argument("--json", action="store_true", help="Emit full data for the selected controls as JSON")
    vuln = sub.add_parser("vulnerabilities", help="Find Fedora security-advisory CVE leads for installed RPMs")
    vuln.add_argument("--state", type=Path, help="Generated rules file for CVE-to-control leads")
    vuln.add_argument("--cve", help="Show one CVE and discover mitigation leads")
    vuln.add_argument("--cve-record", type=Path, help="Use a local published CVE 5 record for --cve")
    vuln.add_argument("--json", action="store_true", help="Emit structured output")
    posture = sub.add_parser("posture", help="Experimental runtime checks for six controls")
    posture.add_argument("--service", help="Include service-scoped checks for this systemd unit")
    posture.add_argument("--fixture", type=Path, help="Use explicitly simulated observations")
    posture.add_argument("--all", action="store_true", help="Also list controls without a runtime inspector")
    posture.add_argument("--json", action="store_true", help="Emit a structured posture report")
    assess = sub.add_parser("assess", help="Discover candidate controls for a CVE")
    assess.add_argument("cve", help="CVE identifier, for example CVE-2024-21626")
    assess.add_argument("--cme", nargs="+", action="extend", help="Optional: evaluate these CME IDs instead of discovering candidates")
    assess.add_argument("--cve-record", type=Path, help="Use a local CVE 5 record instead of accessing CVE Services")
    assess.add_argument("--service", help="Scope service controls to this systemd unit")
    assess.add_argument("--fixture", type=Path, help="Use explicitly simulated inventory observations")
    assess.add_argument("--json", action="store_true", help="Emit a structured report")
    return p


def render(report: dict) -> str:
    scope, control, obs, candidate = (report[k] for k in ("scope", "control", "observation", "candidate"))
    props = obs["unit_properties"]
    lines = [f"Report generated: {report['report_generated_at']}",
             f"Service: {scope['service']}  |  Source: {scope['observation_source']}",
             f"Platform: {scope['platform']['id']} {scope['platform']['version']}",
             f"Control: {control['cme_id']} — {control['name']} ({control['evidence_state']})",
             f"Implementation: {control['implementation_id']}  |  {control['review_status']}",
             f"Candidate state: {candidate['state']}", "", "Observed unit configuration:"]
    for k in ("Id", "LoadState", "ActiveState", "MainPID", "FragmentPath", "DropInPaths", "ProtectSystem", "ReadWritePaths"):
        lines.append(f"  {k}: {props.get(k, 'unknown') or '(empty)'}")
    if obs["error"]:
        lines.append(f"  Inspection error: {obs['error']}")
    lines += [f"  Runtime effect: {obs['runtime_effect']} (loaded unit settings do not prove runtime enforcement)",
              f"  Configuration owner: {obs['configuration_owner']}", "", f"Intent: {candidate['intent']}"]
    if candidate["fragment"]:
        lines += ["", "Candidate fragment to review and test — NOT applied:", candidate["fragment"].rstrip()]
    lines += ["", "Limitations:"] + [f"  - {x}" for x in candidate["limitations"]]
    lines += ["", "Before any change:"] + [f"  - {x}" for x in candidate["operator_checks"]]
    lines += ["", report["notice"]]
    return "\n".join(lines)


def _safe_text(value: object) -> str:
    return "".join(ch if ch.isprintable() or ch == "\n" else " " for ch in str(value))


def _add_command(lines: list[str], label: str, value: object, indent: str = "    ") -> None:
    if not isinstance(value, str) or not value.strip():
        return
    parts = _safe_text(value).splitlines()
    lines.append(f"{indent}{label}: {parts[0]}")
    lines.extend(f"{indent}    {part}" for part in parts[1:])


def render_platform_inventory(report: dict, summary: bool = False) -> str:
    env, coverage = report["environment"], report["coverage"]
    lines = [f"Environment: {env['system']} / {env['distribution']} {env['version']}",
             f"Matched verification platforms: {', '.join(env['verification_platforms'])}",
             f"Synced: {report['synced_at']} | Source: {report['source']['location']}",
             f"Inventory: {coverage['platform_matched']} of {coverage['taxonomy_entries']} controls match; "
             f"{coverage['with_known_mitigations']} have platform-matching known mitigations; showing {coverage['shown']}.",
             report["notice"], ""]
    if not report["controls"]:
        lines.append("No controls to display. Use --all to include controls without matching known mitigation commands.")
    statuses = report.get("mitigation_status")
    if statuses:
        counts = statuses["counts"]
        lines += [f"Known mitigation status: {counts['enabled']} enabled, {counts['disabled']} disabled, "
                  f"{counts['partial']} partial, {counts['unknown']} unknown.", statuses["scope"], ""]
    for control in report["controls"]:
        if summary:
            count = len(control["known_mitigations"])
            label = "known mitigation" if count == 1 else "known mitigations"
            lines.append(f"{control['cme_id']} — {_safe_text(control['name'])} ({count} {label})")
            if statuses:
                for recipe in control["known_mitigations"]:
                    status = recipe["status_check"]
                    lines.append(f"  {_safe_text(recipe['id'])}: {status['state'].upper()} — {status['reason']} (verification: {status.get('review_status', 'unknown')})")
            continue
        lines.append(f"{control['cme_id']} — {_safe_text(control['name'])} [control status: not checked]")
        if control.get("description"):
            _add_command(lines, "Taxonomy description (unverified)", control["description"], "  ")
        for check in control.get("verification", []):
            _add_command(lines, f"Verification [{check.get('platform', 'unknown')}]", check.get("command"), "  ")
            if check.get("expected") is not None:
                _add_command(lines, "Expected", check["expected"], "    ")
        if not control["known_mitigations"]:
            lines.append("  Known mitigations: none for matched platform")
        for recipe in control["known_mitigations"]:
            lines.append(f"  Known mitigation: {_safe_text(recipe['id'])} — {_safe_text(recipe['name'])} [{recipe['platform']}]")
            if recipe.get("rule"):
                generation = recipe["rule"]["generation"]
                lines.append(f"    Rule: {generation['state']} — {generation['reason']}")
                spec = recipe["rule"].get("verification") or {}
                if spec.get("review_status"):
                    lines.append(f"    Verification review: {spec['review_status']}")
            if recipe.get("status_check"):
                status = recipe["status_check"]
                lines.append(f"    Status: {status['state'].upper()} — {status['reason']}")
                for evidence in status["evidence"]:
                    value = evidence["value"] if evidence["value"] is not None else f"unavailable ({evidence['error']})"
                    lines.append(f"      {_safe_text(evidence['path'])}: {_safe_text(value)}")
            _add_command(lines, "Precondition (not checked)", recipe.get("precondition"))
            if not recipe["steps"]:
                lines.append("    No steps provided in taxonomy")
            for index, step in enumerate(recipe["steps"], 1):
                if step.get("description"):
                    lines.append(f"    Step {index}: {_safe_text(step['description'])}")
                else:
                    lines.append(f"    Step {index}:")
                _add_command(lines, "Command (not run)", step.get("command"), "      ")
                flags = [f"{key}={step[key]}" for key in ("requires_restart", "reversible", "idempotent") if key in step]
                if flags:
                    lines.append("      Metadata (unverified): " + ", ".join(flags))
            _add_command(lines, "Recipe verification (not run)", recipe.get("legacy_verification"))
        lines.append("")
    return "\n".join(lines).rstrip()


def format_evidence(evidence: dict) -> str | None:
    if not evidence:
        return None
    if all(isinstance(value, dict) for value in evidence.values()):
        return "; ".join(f"{key}={value.get('value') if value.get('value') is not None else 'unknown'}"
                         for key, value in evidence.items())
    keys = ("Id", "LoadState", "ActiveState", "MainPID", "ProtectSystem", "NoNewPrivileges", "ReadWritePaths")
    return "; ".join(f"{key}={evidence[key] or '(empty)'}" for key in keys if key in evidence) or None


def render_inventory(report: dict, show_all: bool = False) -> str:
    env, coverage = report["environment"], report["coverage"]
    lines = [f"Inventory generated: {report['generated_at']}",
             f"Environment: {env['os_id']} {env['os_version']} | source: {env['source']} | container: {env['container']}",
             report["scope_warning"],
             f"Coverage: {coverage['implemented_inspectors']} purpose-built inspectors / {coverage['taxonomy_entries']} taxonomy entries; {coverage['unassessed_entries']} unassessed.",
             ""]
    for row in report["controls"]:
        if row["scope"] == "unassessed" and not show_all:
            continue
        lines += [f"{row['cme_id']}  {row['status']}  [{row['scope']}]  {row['name']}", f"  {row['reason']}"]
        evidence = format_evidence(row["evidence"])
        if evidence:
            lines.append(f"  Evidence: {evidence}")
        if row["remediation"]:
            lines += [f"  Remediation: {row['remediation']['id']} — {row['remediation']['availability']}",
                      f"  Potential effect (not CVE-specific): {row['potential_effect']}"]
    lines += ["", "Only listed inspectors were evaluated; unassessed does not mean absent or safe.",
              "Use --all for unassessed controls, or assess CVE-YYYY-NNNN to discover candidates."]
    return "\n".join(lines)


def render_assessment(report: dict) -> str:
    env = report["environment"]
    lines = [f"Assessment: {report['cve']} | {env['os_id']} {env['os_version']} | {env['source']}",
             report["scope_warning"], report["notice"], ""]
    discovery = report.get("discovery")
    if discovery:
        lines.append(f"CVE source: {discovery['record_source']}")
        if discovery.get("record_updated_at"):
            lines.append(f"CVE record updated: {discovery['record_updated_at']}")
        if discovery.get("record_error"):
            lines.append(f"CVE lookup incomplete: {discovery['record_error']}")
        weaknesses = discovery["weaknesses"]
        lines.append("Recorded weaknesses: " + (", ".join(f"{w['cwe_id']} ({w['provider']})" for w in weaknesses) if weaknesses else "none available"))
        lines.append(f"Candidates: {discovery['candidate_count']} ({discovery['status']})")
        if not report["controls"]:
            lines.append("No candidate mappings found; this does not establish that no mitigations exist.")
        lines.append("")
    prior_group = None
    for row in report["controls"]:
        if discovery:
            group = ("Advisory-backed leads" if any(m["type"] == "curated_vendor_advisory" for m in row.get("discovery_matches", []))
                     else "Additional weakness-based leads (not CVE-specific)")
            if group != prior_group:
                lines += [group + ":", ""]
                prior_group = group
        lines += [f"{row['cme_id']}  {row['status']}  [{row['scope']}]  {row['name']}",
                  f"  Observation: {row['reason']}",
                  f"  Taxonomy evidence: {row['evidence_state']}",
                  f"  CVE relationship: {row['cve_relationship']}",
                  "  Affected-product and workload applicability: unknown",
                  f"  CVE-specific risk reduction: unknown — {row['risk_impact']['reason']}"]
        for match in row.get("discovery_matches", []):
            if match["type"] == "curated_vendor_advisory":
                lines += [f"  Advisory lead: {match['summary']}", f"    Conditions: {match['conditions']}",
                          f"    Source: {match['source']} (checked {match['source_checked_at']}; not automatically refreshed)",
                          f"    {match['review_status']}"]
            else:
                lines.append(f"  Weakness lead: {match['cwe_id']} ({match['provider']}); taxonomy relationship {match['method']}, evidence {match['relationship_evidence_state']}")
        evidence = format_evidence(row["evidence"])
        if evidence:
            lines.append(f"  Evidence: {evidence}")
        if row["potential_effect"]:
            lines += [f"  Potential effect, IF relevant: {row['potential_effect']}", f"  Limitation: {row['limitation']}"]
        if row.get("unassessed_taxonomy_description"):
            lines.append(f"  Taxonomy description (unverified for this CVE and environment): {row['unassessed_taxonomy_description']}")
        remediation = row["remediation"]
        if remediation:
            lines += [f"  Remediation: {remediation['id']} — {remediation['availability']}",
                      f"    Enable: {remediation['enable']}", f"    Disable / rollback: {remediation['disable']}",
                      f"    {remediation['authorization_and_management']}", "    Preview only: no changes are performed."]
        elif row.get("unassessed_taxonomy_remediations"):
            lines.append("  Taxonomy lists these remediations, but their applicability and safety have NOT been checked:")
            lines.extend(f"    {r['id']} [{r['platform']}]: {r['name']}" for r in row["unassessed_taxonomy_remediations"])
        lines.append("")
    return "\n".join(lines).rstrip()


def main(argv: list[str] | None = None) -> int:
    argument_parser = parser()
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if raw_args:
        from .inventory import CVE_RE
        if CVE_RE.fullmatch(raw_args[0].upper()):
            raw_args.insert(0, "assess")
    args = argument_parser.parse_args(raw_args)
    if args.command is None:
        args = argument_parser.parse_args(["inventory"])
    try:
        if args.command == "tui":
            from . import tui
            return tui.run(args.source, args.state)
        if args.command == "vulnerabilities":
            from . import discovery, platform_inventory, rules, vulnerabilities
            if args.cve_record and not args.cve:
                raise GuardError("--cve-record requires --cve")
            environment = platform_inventory.detect_environment()
            report = vulnerabilities.scan(environment)
            if args.cve:
                cve = discovery.normalize_cve(args.cve)
                document = rules.load_rules(args.state or rules.default_rules_path(), environment)
                assessment = vulnerabilities.fetch_assessment(cve, document, environment, args.cve_record)
                leads = assessment["mitigation_leads"]
                report["selected_cve"] = assessment
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                print(vulnerabilities.render(report))
                if args.cve:
                    print(f"\n{cve}: {len(leads)} weakness-based mitigation leads; applicability and risk reduction UNKNOWN")
                    for metric in assessment["base_cvss"]:
                        print(f"  Published base CVSS {_safe_text(metric['version'])}: {metric['base_score']} ({_safe_text(metric['provider'])}); not effective risk")
                    if not leads:
                        print("  No leads found does not establish that mitigations do not exist.")
                    for lead in leads:
                        print(f"  {lead['cme_id']}/{lead['mitigation_id']}: {lead['status']['state'].upper()} — {_safe_text(lead['mitigation'])}")
            return 0
        if args.command in ("sync", "inventory"):
            from . import platform_inventory, rules, taxonomy_sync
            path = args.state or rules.default_rules_path()
            environment = platform_inventory.detect_environment()
            if args.command == "sync":
                document = rules.compile_rules(args.source, environment)
                rules.save_rules(document, path)
                print(f"Generated {sum(document['generation'].values())} known mitigation rules from {document['source']['location']}")
                print(f"Rules: {path} | checkable (not necessarily reviewed): {document['generation']['ready']}, needs review: {document['generation']['needs_review']}, needs context: {document['generation']['needs_context']}")
                print("Run 'python3 -m cme_guard inventory' (with the same --state, if specified).")
                return 0
            document = rules.load_rules(path, environment)
            report = document
            if args.cme:
                cid = args.cme.upper()
                if not taxonomy_sync.ID_RE.fullmatch(cid):
                    raise GuardError(f"Invalid CME ID: {args.cme}")
                report["controls"] = [row for row in report["controls"] if row["cme_id"] == cid]
                if not report["controls"]:
                    raise GuardError(f"{cid} is not in this platform-filtered inventory")
            elif not args.all:
                report["controls"] = [row for row in report["controls"] if row["known_mitigations"]]
            report["coverage"]["shown"] = len(report["controls"])
            if args.status:
                from . import structured_verification
                from datetime import datetime, timezone
                checked_at = datetime.now(timezone.utc).isoformat()
                counts = {"enabled": 0, "disabled": 0, "partial": 0, "unknown": 0}
                for control in report["controls"]:
                    for mitigation in control["known_mitigations"]:
                        result = structured_verification.evaluate(mitigation["rule"].get("verification"), environment, checked_at)
                        mitigation["status_check"] = result
                        counts[result["state"]] += 1
                report["mitigation_status"] = {"checked_at": checked_at, "counts": counts,
                                                "scope": structured_verification.SCOPE,
                                                "method": "Structured read-only probes; taxonomy shell commands were not executed."}
                report["notice"] = ("Platform matches are candidates, not proof a control applies. Status uses structured read-only probes; "
                                    "rules needing review or unsupported probes remain unknown. Structured checks can still be unreviewed; "
                                    "preconditions and changes were not run. "
                                    "Displayed taxonomy commands may contain placeholders, destructive operations, or reboots.")
            summary = args.summary or not (args.details or args.cme)
            print(json.dumps(report, indent=2) if args.json else render_platform_inventory(report, summary))
            return 0
        if args.command in ("posture", "assess"):
            from . import inventory
            observed = (inventory.collect_fixture(args.fixture, args.service) if args.fixture
                        else inventory.collect_live(args.service))
            report = inventory.make_inventory(observed)
            if args.command == "assess":
                if args.cme:
                    if args.cve_record:
                        raise GuardError("--cve-record cannot be combined with manual --cme selection")
                    report = inventory.make_assessment(args.cve, args.cme, report)
                else:
                    from . import discovery
                    cve = discovery.normalize_cve(args.cve)
                    try:
                        record, source = discovery.get_record(cve, args.cve_record)
                        report = discovery.discover(cve, record, source, report)
                    except discovery.RecordUnavailable as exc:
                        report = discovery.discover(cve, None, "CVE Services unavailable", report, str(exc))
                        if not report["controls"]:
                            raise GuardError(f"{exc}; no local CVE-specific mapping is available. Use --cve-record or --cme offline.") from exc
                print(json.dumps(report, indent=2) if args.json else render_assessment(report))
            else:
                print(json.dumps(report, indent=2) if args.json else render_inventory(report, args.all))
            return 2 if observed.get("error") else 0
        if args.command == "catalog":
            from . import inventory
            catalog = inventory.load_catalog()
            entries = inventory.load_entries()
            for cid, item in catalog.items():
                entry = entries.get(cid)
                if not entry:
                    print(f"{cid}: taxonomy entry unavailable")
                    continue
                freshness = "current" if inventory.entry_current(cid, item, entry) else "stale"
                print(f"{cid}: {entry.get('control_name', '')} [{item['scope']}] — {freshness}")
                print(f"  Known mitigation: {item['remediation_id']} | evidence: {entry.get('evidence_state', 'unknown')}")
            print("Bindings are experimental, not product-reviewed; no taxonomy commands are executed.")
            return 0
        item, entry = load_candidate()
        validate_unit(args.service)
        observed = inspect_fixture(args.service, args.fixture) if args.fixture else inspect_live(args.service)
        report = build_report(args.service, item, entry, observed)
        print(json.dumps(report, indent=2) if args.json else render(report))
        # Unknown is intentionally non-successful for scripting; fixture results remain marked simulated.
        return 2 if report["candidate"]["state"] == "unknown" else 0
    except GuardError as exc:
        print(f"cme-guard: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
