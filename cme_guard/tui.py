"""Read-only curses browser for generated Guard rules.

Curses is confined to the main thread; workers return whole results via a queue.
Neither the browser nor its workers execute taxonomy-provided shell commands.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
from pathlib import Path
import queue
import sys
import textwrap
import threading
from typing import Any

from . import core, platform_inventory, rules, structured_verification, vulnerabilities


def safe(value: Any) -> str:
    """Remove terminal control characters from untrusted taxonomy content."""
    return "".join(c if c.isprintable() else " " for c in str(value))


def mitigation_status(item: dict) -> str:
    return str(item.get("status_check", {}).get("state", "not checked")).upper()


def detail_lines(control: dict, item: dict | None) -> list[str]:
    lines = [f"{control['cme_id']} - {control['name']}",
             "Platform match is a candidate, not proof of workload applicability or CVE protection.",
             "", f"Control description: {control.get('description', 'None provided')}"]
    if item is None:
        lines.extend(["", f"Known mitigations: {len(control['known_mitigations'])}",
                      "Open a mitigation for its status, evidence, and proposed commands."])
        return lines
    rule = item.get("rule") or {}
    generation = rule.get("generation") or {}
    spec = rule.get("verification") or {}
    result = item.get("status_check")
    source = rule.get("source") or {}
    lines += ["", f"Known mitigation: {item.get('id')} - {item.get('name')}",
              f"Platform: {item.get('platform')}", f"Status: {mitigation_status(item)}",
              f"Rule: {generation.get('state', 'unknown')} - {generation.get('reason', 'Not provided')}",
              f"Verification review: {spec.get('review_status', 'unknown')}",
              f"Source: {source.get('cme_id', control['cme_id'])} / {source.get('mitigation_id', item.get('id'))}",
              f"Source entry SHA-256: {source.get('entry_sha256', 'unknown')}"]
    if result:
        lines += [f"Checked at: {result.get('checked_at', 'unknown')}",
                  f"Reason: {result.get('reason', 'Not provided')}"]
        for evidence in result.get("evidence", []):
            value = evidence.get("value")
            lines.append(f"Evidence {evidence.get('path', 'unknown')}: " +
                         str(value if value is not None else f"unavailable ({evidence.get('error', 'unknown')})"))
        lines.append(f"Scope: {result.get('scope', structured_verification.SCOPE)}")
    else:
        lines.append("Press c in the inventory to check supported statuses.")
    if spec.get("limitations"):
        lines.extend(f"Verification limitation: {value}" for value in spec["limitations"])
    if item.get("precondition"):
        lines.append(f"Precondition (not checked): {item['precondition']}")
    lines += ["", "Proposed taxonomy steps (unreviewed, never run by Guard):"]
    for index, step in enumerate(item.get("steps", []), 1):
        lines.append(f"{index}. {step.get('description', '')}")
        if step.get("command"):
            lines.extend("    " + part for part in str(step["command"]).splitlines())
        flags = [f"{key}={step[key]}" for key in ("requires_restart", "reversible", "idempotent") if key in step]
        if flags:
            lines.append("    Metadata (unverified): " + ", ".join(flags))
    return lines


def vulnerability_details(row: dict, all_leads: dict[str, list]) -> list[str]:
    lines = [row["cve"], "Affectedness and fix status: UNKNOWN",
             "A reference is a lead, not proof this installed package is affected or fixed.", ""]
    for advisory in row["advisories"]:
        lines += [f"Advisory: {advisory['id']} ({advisory['severity']})",
                  f"Reference: {advisory['reference']}"]
        for package in advisory.get("installed_packages", []):
            lines.append(f"Installed: {package['name']}-{package['epoch']}:{package['version']}-{package['release']}.{package['arch']}")
        lines += [f"Update package: {name}" for name in advisory["update_packages"]]
    lines += ["", "Mitigation leads: "]
    if row["cve"] not in all_leads:
        lines.append("Press g to fetch a CVE record and compare weaknesses to generated rules.")
    else:
        assessment = all_leads[row["cve"]]
        for metric in assessment.get("base_cvss", []):
            lines.append(f"Published base CVSS {metric['version']}: {metric['base_score']} ({metric['provider']}); not effective risk")
        lines.append("Current and projected risk: UNKNOWN")
        leads = assessment["mitigation_leads"]
        if not leads:
            lines.append("No weakness-based leads found; this does not establish that none exist.")
        for lead in leads:
            lines += [f"{lead['cme_id']}/{lead['mitigation_id']}: {lead['status']['state'].upper()} - {lead['mitigation']}",
                      f"Status reason: {lead['status']['reason']}", lead["effect"]]
            for step in lead.get("steps", []):
                if step.get("command"):
                    lines.append(f"Taxonomy step (not executed; unreviewed): {step['command']}")
    lines += ["", vulnerabilities.SCOPE]
    return lines


class Browser:
    """UI state and asynchronous operations, independent of curses for testing."""
    def __init__(self, source: str, path: Path, environment: dict):
        self.source, self.path, self.environment = source, path, environment
        self.document: dict | None = None
        self.expanded: set[str] = set()
        self.selection = 0
        self.offset = 0
        self.details = False
        self.detail_offset = 0
        self.show_all = False
        self.view = "controls"
        self.vulnerability_report: dict | None = None
        self.vulnerability_leads: dict[str, list] = {}
        self.vulnerability_selection = 0
        self.vulnerability_offset = 0
        self.busy: str | None = None
        self.messages: queue.Queue = queue.Queue()
        try:
            self.document = rules.load_rules(path, environment)
            self.message = "Loaded generated rules."
        except core.GuardError as exc:
            self.message = f"{exc}  Press s to sync."

    def rows(self) -> list[tuple[dict, dict | None]]:
        if not self.document:
            return []
        rows: list[tuple[dict, dict | None]] = []
        for control in self.document["controls"]:
            if not self.show_all and not control["known_mitigations"]:
                continue
            rows.append((control, None))
            if control["cme_id"] in self.expanded:
                rows.extend((control, item) for item in control["known_mitigations"])
        return rows

    def selected(self) -> tuple[dict, dict | None] | None:
        rows = self.rows()
        if not rows:
            self.selection = 0
            return None
        self.selection = max(0, min(self.selection, len(rows) - 1))
        return rows[self.selection]

    def selected_cve(self) -> dict | None:
        rows = self.vulnerability_report.get("cves", []) if self.vulnerability_report else []
        if not rows:
            self.vulnerability_selection = 0
            return None
        self.vulnerability_selection = max(0, min(self.vulnerability_selection, len(rows) - 1))
        return rows[self.vulnerability_selection]

    def move(self, delta: int) -> None:
        if self.details:
            self.detail_offset = max(0, self.detail_offset + delta)
        elif self.view == "vulnerabilities":
            self.vulnerability_selection += delta
            self.selected_cve()
        else:
            self.selection += delta
            self.selected()

    def toggle(self) -> None:
        selected = self.selected()
        if not selected:
            return
        control, item = selected
        if item is not None:
            self.details = True
            self.detail_offset = 0
        elif control["cme_id"] in self.expanded:
            self.expanded.remove(control["cme_id"])
        else:
            self.expanded.add(control["cme_id"])

    def start(self, operation: str) -> None:
        if self.busy:
            self.message = f"{self.busy.capitalize()} already in progress."
            return
        if operation in ("check", "leads") and not self.document:
            self.message = "No rules loaded. Press s in controls to sync first."
            return
        selected_cve = self.selected_cve() if operation == "leads" else None
        if operation == "leads" and not selected_cve:
            self.message = "No CVE selected."
            return
        cve = selected_cve["cve"] if selected_cve else None
        self.busy = operation
        self.message = f"{operation.capitalize()} in progress..."
        # Make a private copy, so no worker ever mutates state being rendered.
        document = copy.deepcopy(self.document)
        def work() -> None:
            try:
                if operation == "sync":
                    result = rules.compile_rules(self.source, self.environment)
                    rules.save_rules(result, self.path)
                elif operation == "scan":
                    result = vulnerabilities.scan(self.environment)
                elif operation == "leads":
                    result = (cve, vulnerabilities.fetch_assessment(cve, document, self.environment))
                else:
                    result = document
                    checked_at = datetime.now(timezone.utc).isoformat()
                    for control in result["controls"]:
                        for item in control["known_mitigations"]:
                            item["status_check"] = structured_verification.evaluate(
                                (item.get("rule") or {}).get("verification"), self.environment, checked_at)
                self.messages.put((operation, result, None))
            except Exception as exc:
                self.messages.put((operation, None, f"{type(exc).__name__}: {exc}"))
        threading.Thread(target=work, daemon=True, name=f"guard-{operation}").start()

    def poll(self) -> None:
        try:
            operation, document, error = self.messages.get_nowait()
        except queue.Empty:
            return
        self.busy = None
        if error:
            self.message = f"{operation.capitalize()} failed: {error}"
            return
        if operation == "scan":
            self.vulnerability_report = document
            self.vulnerability_leads.clear()
            self.vulnerability_selection = self.vulnerability_offset = 0
            self.message = (f"Scan: {len(document['cves'])} CVE leads; "
                            f"{len(document.get('advisories_missing_details', []))} advisories missing details; affectedness unknown.")
            return
        if operation == "leads":
            cve, assessment = document
            self.vulnerability_leads[cve] = assessment
            self.message = f"{len(assessment['mitigation_leads'])} weakness-based leads; CVE protection not established."
            return
        self.document = document
        if operation == "sync":
            self.vulnerability_leads.clear()
            self.expanded.clear()
            self.selection = self.offset = self.detail_offset = 0
            self.details = False
            self.message = "Sync complete; statuses have not been checked."
        else:
            counts = {state: 0 for state in ("enabled", "disabled", "partial", "unknown")}
            for control in document["controls"]:
                for item in control["known_mitigations"]:
                    state = item["status_check"]["state"]
                    counts[state] = counts.get(state, 0) + 1
            self.message = "Status check complete: " + ", ".join(f"{n} {s}" for s, n in counts.items()) + "."


def _write(screen: Any, y: int, x: int, text: str, width: int, attr: int = 0) -> None:
    if width <= 0:
        return
    try:
        # Avoid writing the bottom-right cell, which can raise on many terminals.
        screen.addnstr(y, x, safe(text), width, attr)
    except Exception as exc:
        import curses
        if not isinstance(exc, curses.error):
            raise


def draw(screen: Any, browser: Browser, curses: Any) -> None:
    screen.erase()
    height, width = screen.getmaxyx()
    if height < 6 or width < 35:
        if height and width > 1:
            _write(screen, 0, 0, "Terminal too small (min 35x6); resize or q to quit.", width - 1)
        screen.refresh()
        return
    env = browser.environment
    title = f"CME Guard | {env['distribution']} {env['version']} | {browser.path}"
    _write(screen, 0, 0, title, width - 1, curses.A_BOLD)
    _write(screen, 1, 0, "Platform match != applicability; taxonomy commands are NOT executed.", width - 1)
    body_height = height - 5
    if browser.details:
        if browser.view == "vulnerabilities":
            chosen = browser.selected_cve()
            raw = vulnerability_details(chosen, browser.vulnerability_leads) if chosen else ["No CVE selected."]
        else:
            chosen = browser.selected()
            raw = detail_lines(*chosen) if chosen else ["No item selected."]
        lines = []
        for line in raw:
            lines.extend(textwrap.wrap(safe(line), width=max(1, width - 2), replace_whitespace=False,
                                       drop_whitespace=False) or [""])
        browser.detail_offset = min(browser.detail_offset, max(0, len(lines) - body_height))
        for n, line in enumerate(lines[browser.detail_offset:browser.detail_offset + body_height]):
            _write(screen, n + 2, 0, line, width - 1)
        keys = ("Up/Down: scroll  g: find mitigation leads  b/Esc: back  q: quit"
                if browser.view == "vulnerabilities" else
                "Up/Down/PgUp/PgDn: scroll  Esc/Backspace: back  q: quit")
    elif browser.view == "vulnerabilities":
        report = browser.vulnerability_report
        rows = report["cves"] if report else []
        browser.selected_cve()
        browser.vulnerability_offset = max(0, min(browser.vulnerability_offset, max(0, len(rows) - body_height)))
        if browser.vulnerability_selection < browser.vulnerability_offset:
            browser.vulnerability_offset = browser.vulnerability_selection
        if browser.vulnerability_selection >= browser.vulnerability_offset + body_height:
            browser.vulnerability_offset = browser.vulnerability_selection - body_height + 1
        for n, row in enumerate(rows[browser.vulnerability_offset:browser.vulnerability_offset + body_height]):
            text = f"{row['cve']}  [{row['confidence']}]  affected/fix: UNKNOWN"
            _write(screen, n + 2, 0, text, width - 1,
                   curses.A_REVERSE if n + browser.vulnerability_offset == browser.vulnerability_selection else 0)
        if not rows:
            _write(screen, 2, 0, "No CVE leads. Not proof that the system has no vulnerabilities.", width - 1)
        keys = "Up/Down: move  Enter: details  g: mitigation leads  r: rescan  v: controls  q: quit"
    else:
        rows = browser.rows()
        browser.selected()
        browser.offset = max(0, min(browser.offset, max(0, len(rows) - body_height)))
        if browser.selection < browser.offset:
            browser.offset = browser.selection
        if browser.selection >= browser.offset + body_height:
            browser.offset = browser.selection - body_height + 1
        for n, (control, item) in enumerate(rows[browser.offset:browser.offset + body_height]):
            if item is None:
                marker = "-" if control["cme_id"] in browser.expanded else "+"
                text = f"{marker} {control['cme_id']}  {control['name']} ({len(control['known_mitigations'])})"
            else:
                text = f"    [{mitigation_status(item)}] {item['id']} - {item['name']}"
            _write(screen, n + 2, 0, text, width - 1,
                   curses.A_REVERSE if n + browser.offset == browser.selection else 0)
        if not rows:
            _write(screen, 2, 0, "No controls to show. Sync or press a to include empty controls.", width - 1)
        keys = "Up/Down: move  Enter: open  c: check  s: sync  v: CVEs  a: all  q: quit"
    _write(screen, height - 3, 0, browser.message, width - 1)
    _write(screen, height - 2, 0, keys, width - 1)
    _write(screen, height - 1, 0, "Statuses are runtime evidence, not proof of CVE risk reduction.", width - 1)
    screen.refresh()


def event_loop(screen: Any, browser: Browser, curses: Any) -> None:
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    screen.keypad(True)
    screen.timeout(150)
    while True:
        browser.poll()
        draw(screen, browser, curses)
        key = screen.getch()
        if key in (ord("q"), ord("Q")):
            break
        if key in (curses.KEY_UP, ord("k")):
            browser.move(-1)
        elif key in (curses.KEY_DOWN, ord("j")):
            browser.move(1)
        elif key == curses.KEY_PPAGE:
            browser.move(-max(1, screen.getmaxyx()[0] - 5))
        elif key == curses.KEY_NPAGE:
            browser.move(max(1, screen.getmaxyx()[0] - 5))
        elif browser.details and key in (27, curses.KEY_BACKSPACE, 127, ord("b")):
            browser.details = False
        elif browser.view == "vulnerabilities":
            if key in (ord("g"), ord("G")):
                browser.start("leads")
            elif not browser.details and key in (10, 13, curses.KEY_ENTER, curses.KEY_RIGHT, ord("d")) and browser.selected_cve():
                browser.details, browser.detail_offset = True, 0
            elif not browser.details and key in (ord("r"), ord("R")):
                browser.start("scan")
            elif not browser.details and key in (ord("v"), ord("V")):
                browser.view = "controls"
                browser.message = "Control inventory."
        elif not browser.details:
            if key in (10, 13, curses.KEY_ENTER, curses.KEY_RIGHT):
                browser.toggle()
            elif key in (ord("d"), ord("D")) and browser.selected():
                browser.details, browser.detail_offset = True, 0
            elif key in (ord("a"), ord("A")):
                browser.show_all = not browser.show_all
                browser.selection = browser.offset = 0
            elif key in (ord("v"), ord("V")):
                browser.view = "vulnerabilities"
                browser.message = "Fedora advisory leads; not a complete vulnerability scan."
                if browser.vulnerability_report is None:
                    browser.start("scan")
            elif key in (ord("s"), ord("S")):
                browser.start("sync")
            elif key in (ord("c"), ord("C")):
                browser.start("check")


def run(source: str, path: Path | None) -> int:
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise core.GuardError("The interactive interface requires a terminal; use 'inventory' for non-interactive output")
    try:
        import curses
    except ImportError as exc:
        raise core.GuardError("Python curses support is unavailable; install your distribution's curses-enabled Python") from exc
    environment = platform_inventory.detect_environment()
    browser = Browser(source, path or rules.default_rules_path(), environment)
    try:
        curses.wrapper(event_loop, browser, curses)
    except curses.error as exc:
        raise core.GuardError(f"Cannot initialize or use terminal: {exc}") from exc
    return 0
