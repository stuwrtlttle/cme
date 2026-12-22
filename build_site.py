"""Build static HTML site from CME JSON entry files."""

import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

PROJECT_ROOT = Path(__file__).parent
ENTRIES_DIR = PROJECT_ROOT / "data" / "entries"
CATEGORIES_PATH = PROJECT_ROOT / "data" / "categories.json"
README_PATH = PROJECT_ROOT / "README.md"
TEMPLATES_DIR = PROJECT_ROOT / "templates"
OUTPUT_DIR = PROJECT_ROOT / "docs"

TACTIC_ORDER = ["Harden", "Isolate", "Detect", "Evict", "Restore"]

METRIC_NAMES = {
    "AV": "Attack Vector",
    "AC": "Attack Complexity",
    "PR": "Privileges Required",
    "UI": "User Interaction",
    "S": "Scope",
    "C": "Confidentiality",
    "I": "Integrity",
    "A": "Availability",
}


def load_overview_copy():
    """Share the overview and evidence definitions with the README."""
    readme = README_PATH.read_text(encoding="utf-8")
    overview_match = re.search(r"^## Overview\s*\n(.*?)(?=^## )", readme, re.M | re.S)
    evidence_match = re.search(
        r"^### Evidence-State Scoring Model\s*\n(.*?)(?=^### |^## )",
        readme, re.M | re.S,
    )
    if not overview_match or not evidence_match:
        raise ValueError("README is missing the Overview or Evidence-State Scoring Model section")
    paragraphs = overview_match.group(1).strip().split("\n\n")
    if len(paragraphs) < 2:
        raise ValueError("README Overview must begin with two introductory paragraphs")

    def plain_text(text):
        return re.sub(r"\*\*|`", "", " ".join(text.split()))

    evidence = {}
    for state in ("Deterministic", "Quantified", "Unquantified"):
        match = re.search(rf"^\*\*{state}\*\* — (.+)$", evidence_match.group(1), re.M)
        if not match:
            raise ValueError(f"README is missing the {state} evidence definition")
        evidence[state.lower()] = plain_text(match.group(1))
    return {"intro": [plain_text(p) for p in paragraphs[:2]], "evidence": evidence}


def cme_sort_key(entry):
    return int(entry["cme_id"].split("-")[1])


def load_entries():
    entries = []
    for path in sorted(ENTRIES_DIR.glob("CME-*.json")):
        with open(path) as f:
            entry = json.load(f)
        entry["cme_num"] = int(entry["cme_id"].split("-")[1])
        entry["attack_bindings"] = [
            binding for binding in entry.get("framework_bindings", [])
            if binding.get("namespace") == "ATT&CK"
        ]
        entry["attack_relationships"] = [
            rel for rel in entry.get("relationships", [])
            if rel.get("target_namespace") == "ATT&CK"
        ]
        search_parts = [
            entry.get("cme_id", ""),
            entry.get("control_name", ""),
            entry.get("description", ""),
            entry.get("category", ""),
            entry.get("tactic", ""),
            entry.get("control_layer", ""),
            " ".join(entry.get("cwe_relationships", [])),
            " ".join(binding.get("identifier", "") for binding in entry["attack_bindings"]),
            " ".join(binding.get("value", "") for binding in entry["attack_bindings"]),
            " ".join(rel.get("target_id", "") for rel in entry["attack_relationships"]),
        ]
        entry["search_text"] = " ".join(part for part in search_parts if part).lower()
        entries.append(entry)
    entries.sort(key=lambda e: e["cme_num"])
    return entries


def load_categories():
    with open(CATEGORIES_PATH) as f:
        return json.load(f)


def build_taxonomy(entries):
    taxonomy = {}
    for entry in entries:
        tactic = entry["tactic"]
        category = entry["category"]
        taxonomy.setdefault(tactic, {}).setdefault(category, []).append(entry)
    return taxonomy


def build_cwe_map(entries):
    cwe_to_entries = {}
    for entry in entries:
        for cwe in entry.get("cwe_relationships", []):
            cwe_to_entries.setdefault(cwe, []).append(entry)

    cwe_map = []
    for cwe_id, cme_entries in sorted(cwe_to_entries.items()):
        cwe_num = int(cwe_id.replace("CWE-", ""))
        cwe_map.append({"cwe_id": cwe_id, "cwe_num": cwe_num, "entries": cme_entries})
    cwe_map.sort(key=lambda x: x["cwe_num"])
    return cwe_map


def main():
    entries = load_entries()
    category_registry = load_categories()
    taxonomy = build_taxonomy(entries)
    cwe_map = build_cwe_map(entries)

    tactic_counts = {}
    for entry in entries:
        tactic_counts[entry["tactic"]] = tactic_counts.get(entry["tactic"], 0) + 1

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    env = Environment(loader=FileSystemLoader(TEMPLATES_DIR), autoescape=True)

    common = {
        "generated_at": generated_at,
        "total_entries": len(entries),
        "tactic_order": TACTIC_ORDER,
        "tactic_counts": tactic_counts,
        "taxonomy": taxonomy,
        "category_registry": category_registry,
        "metric_names": METRIC_NAMES,
        "overview_copy": load_overview_copy(),
    }

    # docs/ can also contain hand-authored or untracked user artifacts.
    # Never clear the output tree: update only the files generated below.
    # Stale pages are intentionally left for explicit review rather than
    # deleting files that may contain user changes.
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUTPUT_DIR / "entries").mkdir(exist_ok=True)
    (OUTPUT_DIR / "api").mkdir(exist_ok=True)
    current_ids = {entry["cme_id"] for entry in entries}
    stale_ids = sorted({path.stem for directory, suffix in (("entries", ".html"), ("api", ".json"))
                        for path in (OUTPUT_DIR / directory).glob(f"CME-*{suffix}")
                        if re.fullmatch(r"CME-[0-9]{3,4}", path.stem) and path.stem not in current_ids})
    if stale_ids:
        print("WARNING: preserved potentially stale generated pages for review: " + ", ".join(stale_ids))

    # Index
    tmpl = env.get_template("index.html")
    (OUTPUT_DIR / "index.html").write_text(
        tmpl.render(active_page="index", root="", **common)
    )

    # By Tactic
    tmpl = env.get_template("by_tactic.html")
    (OUTPUT_DIR / "by-tactic.html").write_text(
        tmpl.render(active_page="by-tactic", root="", **common)
    )

    # By CWE
    tmpl = env.get_template("by_cwe.html")
    (OUTPUT_DIR / "by-cwe.html").write_text(
        tmpl.render(active_page="by-cwe", root="", cwe_map=cwe_map, **common)
    )

    # Search
    tmpl = env.get_template("search.html")
    (OUTPUT_DIR / "search.html").write_text(
        tmpl.render(active_page="search", root="", all_entries=entries, **common)
    )

    # MCP reference
    tmpl = env.get_template("mcp_reference.html")
    (OUTPUT_DIR / "mcp-reference.html").write_text(
        tmpl.render(active_page="mcp-reference", root="", **common)
    )

    # Individual entries
    tmpl = env.get_template("entry.html")
    for i, entry in enumerate(entries):
        prev_entry = entries[i - 1] if i > 0 else None
        next_entry = entries[i + 1] if i < len(entries) - 1 else None
        (OUTPUT_DIR / "entries" / f"{entry['cme_id']}.html").write_text(
            tmpl.render(
                active_page="entry",
                root="../",
                entry=entry,
                prev_entry=prev_entry,
                next_entry=next_entry,
                **common,
            )
        )

    # Copy CSS
    shutil.copy(TEMPLATES_DIR / "static" / "style.css", OUTPUT_DIR / "style.css")

    # Static JSON API
    api_dir = OUTPUT_DIR / "api"
    api_index = []
    for entry_path in sorted(ENTRIES_DIR.glob("CME-*.json")):
        shutil.copy(entry_path, api_dir / entry_path.name)
        with open(entry_path) as f:
            raw = json.load(f)
        api_index.append({
            "cme_id": raw["cme_id"],
            "control_name": raw["control_name"],
            "tactic": raw["tactic"],
            "category": raw["category"],
            "control_layer": raw.get("control_layer", ""),
        })
    api_index.sort(key=lambda e: int(e["cme_id"].split("-")[1]))
    (api_dir / "entries.json").write_text(
        json.dumps(api_index, indent=2) + "\n"
    )

    print(f"Built {len(entries)} entry pages + 5 index pages + {len(api_index)} API endpoints -> {OUTPUT_DIR}/")


if __name__ == "__main__":
    main()
